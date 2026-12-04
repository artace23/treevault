//! Integration tests. Every test works in a disposable temporary repository;
//! no real user repository is ever touched.

use std::fs;

use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;
mod common;
use common::*;

#[test]
fn help_and_version() {
    let fx = Fx::empty();
    let v = fx.tv(&fx.repo, &["--version"]);
    assert!(v.status.success());
    assert!(String::from_utf8_lossy(&v.stdout)
        .contains(&format!("treevault {}", env!("CARGO_PKG_VERSION"))));
    let h = fx.tv(&fx.repo, &["--help"]);
    let text = String::from_utf8_lossy(&h.stdout);
    assert!(h.status.success() && text.contains("scan") && text.contains("worktrees"));
}

#[test]
fn non_git_directory_fails_with_clean_stdout() {
    let tmp = TempDir::new().unwrap();
    fs::write(tmp.path().join("gitconfig"), "").unwrap();
    let dir = tmp.path().join("plain");
    fs::create_dir(&dir).unwrap();
    let fx = Fx {
        tmp,
        repo: dir.clone(),
    };
    let o = fx.tv(&dir, &["scan", "--json"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(o.stdout.is_empty(), "JSON mode must not print on error");
    assert!(String::from_utf8_lossy(&o.stderr).contains("not a Git repository"));
}

#[test]
fn missing_git_gives_actionable_error() {
    let fx = Fx::new();
    let empty_path = fx.tmp.path().join("empty-path");
    fs::create_dir(&empty_path).unwrap();
    let mut c = Command::new(env!("CARGO_BIN_EXE_treevault"));
    c.arg("scan").current_dir(&fx.repo).env("PATH", &empty_path);
    let o = c.output().unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("Git was not found"));
}

#[test]
fn bare_repository_is_rejected() {
    let fx = Fx::empty();
    let bare = fx.tmp.path().join("bare.git");
    fs::create_dir(&bare).unwrap();
    fx.git(&bare, &["init", "-q", "--bare"]);
    let o = fx.tv(&bare, &["scan"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("working tree"));
}

#[test]
fn empty_repository() {
    let fx = Fx::empty();
    let v = fx.scan_json(&fx.repo, &[]);
    assert_eq!(v["complete"], true);
    let wt = &v["worktrees"][0];
    assert_eq!(wt["head"], Value::Null);
    assert_eq!(wt["branch"], "main");
    assert_eq!(wt["detached"], false);
}

#[test]
fn classifies_ignored_and_untracked_without_reading_contents() {
    let fx = Fx::new();
    fx.write(".env", "SECRET_TOKEN=supersecret123\n");
    fx.write_in(&fx.repo, "app.sqlite3", &[0, 159, 146, 150, 0, 255]);
    fx.write("node_modules/pkg/index.js", "module.exports = 1;\n");
    fx.write("notes.md", "# notes\n");
    fx.write("src/new.rs", "pub fn x() {}\n");
    fx.write("docs/plans/auth.md", "plan\n");

    let o = fx.tv(&fx.repo, &["scan", "--json"]);
    assert!(o.status.success());
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(
        !text.contains("supersecret123"),
        "contents must never be read"
    );
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["complete"], true);

    let env = finding(&v, 0, ".env").expect(".env found");
    assert_eq!(env["category"], "secrets");
    assert_eq!(env["importance"], "high");
    assert_eq!(env["origin"], "ignored");
    assert_eq!(env["size_bytes"], 28);
    assert_eq!(
        finding(&v, 0, "app.sqlite3").unwrap()["category"],
        "databases"
    );
    let nm = finding(&v, 0, "node_modules").expect("generated dir listed once");
    assert_eq!(nm["kind"], "directory");
    assert_eq!(nm["category"], "generated");
    assert!(finding(&v, 0, "node_modules/pkg/index.js").is_none());
    assert_eq!(finding(&v, 0, "notes.md").unwrap()["origin"], "untracked");
    assert_eq!(finding(&v, 0, "src/new.rs").unwrap()["importance"], "high");
    assert_eq!(
        finding(&v, 0, "docs/plans/auth.md").unwrap()["category"],
        "agent_files"
    );

    // Human output is plain and escape-free when piped.
    let h = fx.tv(&fx.repo, &["scan"]);
    let human = String::from_utf8_lossy(&h.stdout);
    assert!(human.contains(".env") && !human.contains('\x1b'));
    assert!(!human.contains("supersecret123"));
}

#[test]
fn scan_is_read_only() {
    let fx = Fx::new();
    fx.write(".env", "A=1\n");
    fx.write("untracked.txt", "x\n");
    fx.write("src/main.rs", "fn main() { changed(); }\n");
    let index_before = fs::read(fx.repo.join(".git/index")).unwrap();
    let files_before = snapshot(&fx.repo);
    let status_before = fx.git(&fx.repo, &["status", "--porcelain", "--ignored"]);

    fx.scan_json(&fx.repo, &["--all"]);
    fx.tv(&fx.repo, &["scan"]);
    fx.tv(&fx.repo, &["worktrees"]);

    assert_eq!(index_before, fs::read(fx.repo.join(".git/index")).unwrap());
    assert_eq!(files_before, snapshot(&fx.repo));
    assert_eq!(
        status_before,
        fx.git(&fx.repo, &["status", "--porcelain", "--ignored"])
    );
}

#[test]
fn reports_staged_and_modified_tracked_files_separately() {
    let fx = Fx::new();
    fx.write("a.txt", "1\n");
    fx.write("b.txt", "1\n");
    fx.git(&fx.repo, &["add", "-A"]);
    fx.git(&fx.repo, &["commit", "-q", "-m", "two"]);
    fx.write("a.txt", "2\n"); // unstaged
    fx.write("b.txt", "2\n");
    fx.git(&fx.repo, &["add", "b.txt"]); // staged
    fx.write("c.txt", "new\n"); // untracked, must not be a tracked change

    let v = fx.scan_json(&fx.repo, &[]);
    let changes = v["worktrees"][0]["tracked_changes"].as_array().unwrap();
    assert_eq!(changes.len(), 2);
    let a = changes.iter().find(|c| c["path"] == "a.txt").unwrap();
    let b = changes.iter().find(|c| c["path"] == "b.txt").unwrap();
    assert_eq!(
        (a["staged"].as_bool(), a["unstaged"].as_bool()),
        (Some(false), Some(true))
    );
    assert_eq!(
        (b["staged"].as_bool(), b["unstaged"].as_bool()),
        (Some(true), Some(false))
    );
    assert!(finding(&v, 0, "c.txt").is_some());
}

#[test]
fn detached_head() {
    let fx = Fx::new();
    fx.git(&fx.repo, &["checkout", "-q", "--detach"]);
    let v = fx.scan_json(&fx.repo, &[]);
    let wt = &v["worktrees"][0];
    assert_eq!(wt["detached"], true);
    assert_eq!(wt["branch"], Value::Null);
    assert!(wt["head"].is_string());
}

#[test]
fn multiple_worktrees() {
    let fx = Fx::new();
    let wt2 = fx.tmp.path().join("wt two");
    fx.git(
        &fx.repo,
        &[
            "worktree",
            "add",
            "-q",
            wt2.to_str().unwrap(),
            "-b",
            "feature",
        ],
    );
    fx.write_in(&wt2, ".env", b"B=2\n");

    // From the main worktree: current scope excludes wt2.
    let v = fx.scan_json(&fx.repo, &[]);
    assert_eq!(v["worktrees"].as_array().unwrap().len(), 1);
    assert!(finding(&v, 0, ".env").is_none());

    // --all covers both.
    let v = fx.scan_json(&fx.repo, &["--all"]);
    let wts = v["worktrees"].as_array().unwrap();
    assert_eq!(wts.len(), 2);
    let linked = wts.iter().position(|w| w["branch"] == "feature").unwrap();
    assert!(finding(&v, linked, ".env").is_some());

    // From inside the linked worktree it is the current one.
    let v = fx.scan_json(&wt2, &[]);
    assert_eq!(v["worktrees"][0]["branch"], "feature");
    assert_eq!(v["worktrees"][0]["current"], true);

    let o = fx.tv(&fx.repo, &["worktrees", "--json"]);
    let w: Value = serde_json::from_slice(&o.stdout).unwrap();
    let list = w["worktrees"].as_array().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list.iter().filter(|x| x["current"] == true).count(), 1);
    assert_eq!(list[0]["main"], true);
}

#[test]
fn unicode_and_spaces_and_subdirectory() {
    let fx = Fx::new();
    fx.write("résumé notes.md", "x");
    fx.write("日本語.txt", "x");
    fx.write("dir with space/файл.py", "x");
    let v = fx.scan_json(&fx.repo.join("src"), &[]); // run from a subdirectory
    for p in ["résumé notes.md", "日本語.txt", "dir with space/файл.py"] {
        assert!(finding(&v, 0, p).is_some(), "missing {p}");
    }
}

#[test]
fn nested_repository_is_flagged() {
    let fx = Fx::new();
    let nested = fx.repo.join("nested");
    fs::create_dir(&nested).unwrap();
    fx.git(&nested, &["init", "-q"]);
    fx.write("nested/file.txt", "x");
    let v = fx.scan_json(&fx.repo, &[]);
    assert_eq!(
        finding(&v, 0, "nested").unwrap()["category"],
        "nested_repository"
    );
}

#[test]
fn links_and_junctions_are_not_followed() {
    let fx = Fx::new();
    let outside = fx.tmp.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("inside.txt"), "x").unwrap();
    fx.write("local_data/x.txt", "x");
    if !make_dir_link(&fx.repo.join("local_data/link"), &outside) {
        eprintln!("skipping: cannot create symlink/junction here");
        return;
    }
    let v = fx.scan_json(&fx.repo, &[]);
    assert_eq!(
        finding(&v, 0, "local_data/link").unwrap()["kind"],
        "symlink"
    );
    assert!(
        v["worktrees"][0]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| !f["path"].as_str().unwrap().ends_with("inside.txt")),
        "link target must not be traversed"
    );
}

#[test]
fn large_generated_directory_is_not_walked() {
    let fx = Fx::new();
    for i in 0..2000 {
        fx.write(&format!("node_modules/pkg{}/f{i}.js", i % 50), "x");
    }
    let v = fx.scan_json(&fx.repo, &[]);
    assert_eq!(v["complete"], true);
    let findings = v["worktrees"][0]["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["path"], "node_modules");
}

#[cfg(unix)]
#[test]
fn non_utf8_path_is_flagged_lossy() {
    use std::os::unix::ffi::OsStrExt;
    let fx = Fx::new();
    let name = std::ffi::OsStr::from_bytes(b"bad-\xff-name.txt");
    if fs::write(fx.repo.join(name), "x").is_err() {
        return; // filesystem forbids non-UTF-8 names (e.g. APFS)
    }
    let v = fx.scan_json(&fx.repo, &[]);
    let found = v["worktrees"][0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["path_lossy"] == true);
    assert!(found);
}

#[cfg(unix)]
#[test]
fn permission_errors_mark_scan_incomplete() {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    struct Restore(PathBuf);
    impl Drop for Restore {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
        }
    }
    let fx = Fx::new();
    fx.write("cache_dir/secret.txt", "x");
    let dir = fx.repo.join("cache_dir");
    let _guard = Restore(dir.clone());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read_dir(&dir).is_ok() {
        return; // running as root: permissions not enforced
    }
    let o = fx.tv(&fx.repo, &["scan", "--json"]);
    assert_eq!(o.status.code(), Some(3));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["complete"], false);
    assert!(!v["worktrees"][0]["issues"].as_array().unwrap().is_empty());
}
