//! Tests for scan safeguards: broad roots, limits, cancellation, timeouts,
//! repository-controlled behavior and hostile names. Disposable repos only.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use treevault::context::{Interrupt, ScanContext};
use treevault::error::Error;
use treevault::git::run_command;
use treevault::scan::{broad_root_reason, scan, ScanOptions};

mod common;
use common::*;

#[test]
fn home_directory_root_is_refused_without_opt_in() {
    let fx = Fx::new();
    let envs: [(&str, &Path); 2] = [("HOME", &fx.repo), ("USERPROFILE", &fx.repo)];
    let o = fx.tv_env(&fx.repo, &["scan", "--json"], &envs);
    assert_eq!(o.status.code(), Some(1));
    assert!(o.stdout.is_empty());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("home directory") && err.contains("--allow-broad-root"));

    let o = fx.tv_env(&fx.repo, &["scan", "--json", "--allow-broad-root"], &envs);
    assert!(o.status.success());
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["warnings"].as_array().unwrap().len(), 1);
}

#[test]
fn filesystem_root_is_broad() {
    let root = Path::new(std::path::MAIN_SEPARATOR_STR);
    assert_eq!(broad_root_reason(root), Some("it is a filesystem root"));
    let fx = Fx::new();
    assert_eq!(broad_root_reason(&fx.repo), None);
}

#[test]
fn repository_filter_commands_are_never_executed() {
    let fx = Fx::new();
    let marker = fx.tmp.path().join("filter-ran.txt");
    let marker_sh = marker.to_string_lossy().replace('\\', "/");
    fx.write(".gitattributes", "*.txt filter=evil\n");
    fx.write("data.txt", "hello\n");
    fx.git(&fx.repo, &["add", "-A"]);
    fx.git(&fx.repo, &["commit", "-q", "-m", "filtered"]);
    fx.git(
        &fx.repo,
        &[
            "config",
            "filter.evil.clean",
            &format!("sh -c 'echo ran >> \"{marker_sh}\"; cat'"),
        ],
    );
    std::thread::sleep(Duration::from_millis(1100));
    fx.write("data.txt", "hello\n"); // same content, newer mtime: forces a content comparison

    // A tracked change, so the "filters disabled" note applies.
    fx.write("src/main.rs", "fn main() { changed(); }\n");

    // Sanity check: plain `git status` DOES run the filter (so the test is meaningful).
    fx.git(&fx.repo, &["status", "--porcelain"]);
    if !marker.exists() {
        eprintln!("skipping: this Git/sh combination did not run the filter");
        return;
    }
    fs::remove_file(&marker).unwrap();

    let v = fx.scan_json(&fx.repo, &[]);
    assert!(
        !marker.exists(),
        "TreeVault must not execute repository filters"
    );
    assert_eq!(v["complete"], true);
    let notes = v["worktrees"][0]["notes"].as_array().unwrap();
    assert!(notes.iter().any(|n| n.as_str().unwrap().contains("filter")));
}

#[test]
fn git_executable_in_the_repository_is_not_used() {
    let fx = Fx::new();
    let fake = fx.repo.join(if cfg!(windows) { "git.exe" } else { "git" });
    fs::copy(env!("CARGO_BIN_EXE_treevault"), &fake).unwrap();
    let v = fx.scan_json(&fx.repo, &[]);
    assert_eq!(v["complete"], true);
}

#[test]
fn submodules_are_not_descended_into() {
    let fx = Fx::new();
    let sub_src = fx.tmp.path().join("sub-src");
    fs::create_dir(&sub_src).unwrap();
    fx.git(&sub_src, &["init", "-q"]);
    fx.write_in(&sub_src, "lib.rs", b"pub fn x() {}\n");
    fx.git(&sub_src, &["add", "-A"]);
    fx.git(&sub_src, &["commit", "-q", "-m", "sub"]);
    fx.git(
        &fx.repo,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            sub_src.to_str().unwrap(),
            "vendor/sub",
        ],
    );
    fx.git(&fx.repo, &["commit", "-q", "-m", "add submodule"]);
    fx.write("vendor/sub/untracked-inside.txt", "x");
    let v = fx.scan_json(&fx.repo, &[]);
    assert_eq!(v["complete"], true);
    assert!(v["worktrees"][0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| !f["path"].as_str().unwrap().starts_with("vendor/sub")));
}

#[test]
fn entry_limit_makes_scan_incomplete() {
    let fx = Fx::new();
    for i in 0..30 {
        fx.write(&format!("u{i}.txt"), "x");
    }
    let ctx = ScanContext {
        max_entries: 5,
        ..ScanContext::default()
    };
    let r = scan(&fx.repo, &ScanOptions::default(), &ctx).unwrap();
    assert!(!r.complete);
    let w = &r.worktrees[0];
    assert_eq!(w.findings.len(), 5);
    assert!(w.issues.iter().any(|i| i.message.contains("entry limit")));
}

#[test]
fn oversized_git_output_is_reported_not_silently_cut() {
    let fx = Fx::new();
    for i in 0..300 {
        fx.write(&format!("untracked-file-number-{i}.txt"), "x");
    }
    let ctx = ScanContext {
        max_git_output: 1000,
        ..ScanContext::default()
    };
    let r = scan(&fx.repo, &ScanOptions::default(), &ctx).unwrap();
    assert!(!r.complete);
    assert!(r.worktrees[0]
        .issues
        .iter()
        .any(|i| i.message.contains("size limit")));
    assert!(r.worktrees[0].findings.len() < 300);
}

#[test]
fn cancellation_before_start_is_an_interrupt_error() {
    let fx = Fx::new();
    let ctx = ScanContext::default();
    ctx.cancel.store(true, Ordering::SeqCst);
    match scan(&fx.repo, &ScanOptions::default(), &ctx) {
        Err(Error::Interrupted(Interrupt::Cancelled)) => {}
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn expired_deadline_is_a_timeout() {
    let fx = Fx::new();
    let ctx = ScanContext::new(Some(Duration::ZERO));
    match scan(&fx.repo, &ScanOptions::default(), &ctx) {
        Err(Error::Interrupted(Interrupt::TimedOut)) => {}
        other => panic!("unexpected: {other:?}"),
    }
}

fn sleeper() -> Command {
    if cfg!(windows) {
        let mut c = Command::new("ping");
        c.args(["-n", "30", "127.0.0.1"]);
        c
    } else {
        let mut c = Command::new("sleep");
        c.arg("30");
        c
    }
}

#[test]
fn long_running_subprocess_is_killed_at_the_deadline() {
    let ctx = ScanContext::new(Some(Duration::from_millis(300)));
    let start = Instant::now();
    let r = run_command(&mut sleeper(), &ctx, 1024);
    assert!(matches!(r, Err(Error::Interrupted(Interrupt::TimedOut))));
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "child was not killed promptly"
    );
}

#[test]
fn long_running_subprocess_is_killed_on_cancel() {
    let ctx = ScanContext::default();
    let flag = ctx.cancel.clone();
    let t = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        flag.store(true, Ordering::SeqCst);
    });
    let start = Instant::now();
    let r = run_command(&mut sleeper(), &ctx, 1024);
    t.join().unwrap();
    assert!(matches!(r, Err(Error::Interrupted(Interrupt::Cancelled))));
    assert!(start.elapsed() < Duration::from_secs(10));
}

#[test]
fn subprocess_output_is_capped() {
    let fx = Fx::new();
    for i in 0..500 {
        fx.write(&format!("f{i}.txt"), "x");
    }
    let mut cmd = Command::new("git");
    cmd.args(["ls-files", "-z", "--others"])
        .current_dir(&fx.repo);
    let out = run_command(&mut cmd, &ScanContext::default(), 500).unwrap();
    assert!(out.truncated);
    assert!(out.stdout.len() <= 500);
}

#[test]
fn timeout_zero_and_custom_values_are_accepted() {
    let fx = Fx::new();
    for t in ["0", "5"] {
        let o = fx.tv(&fx.repo, &["scan", "--timeout", t, "--json"]);
        assert!(o.status.success(), "--timeout {t}");
    }
}

#[cfg(unix)]
#[test]
fn hostile_file_names_cannot_inject_terminal_escapes() {
    use std::os::unix::ffi::OsStrExt;
    let fx = Fx::new();
    let name = std::ffi::OsStr::from_bytes(b"evil-\x1b[2J\x1b]0;pwned\x07-name.txt");
    if fs::write(fx.repo.join(name), "x").is_err() {
        return;
    }
    let o = fx.tv(&fx.repo, &["scan"]);
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(text.contains("evil-"));
    assert!(!text.contains('\x1b') && !text.contains('\x07'));
}

/// Git exits 0 but warns on stderr when it cannot read a path. That must make
/// the scan incomplete instead of being swallowed.
#[cfg(windows)]
#[test]
fn git_warnings_on_stderr_make_the_scan_incomplete() {
    let fx = Fx::new();
    let segment = "s".repeat(60);
    let deep = (0..6)
        .map(|_| segment.as_str())
        .collect::<Vec<_>>()
        .join("/");
    fx.write(&format!("{deep}/file.txt"), "x");
    let o = fx.tv(&fx.repo, &["scan", "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(
        v["complete"],
        false,
        "stderr: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(o.status.code(), Some(3));
    assert!(v["worktrees"][0]["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["message"]
            .as_str()
            .unwrap()
            .contains("Git reported problems")));
}
