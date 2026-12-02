//! Shared fixtures for integration tests (disposable repositories only).
#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::TempDir;

pub struct Fx {
    pub tmp: TempDir,
    pub repo: PathBuf,
}

pub fn isolate(cmd: &mut Command, tmp: &Path) {
    cmd.env("GIT_CONFIG_GLOBAL", tmp.join("gitconfig"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HOME", tmp)
        .env("USERPROFILE", tmp)
        .env("XDG_CONFIG_HOME", tmp)
        // Never discover a repository above the disposable directory.
        .env("GIT_CEILING_DIRECTORIES", tmp.parent().unwrap_or(tmp))
        .env_remove("NO_COLOR");
}

impl Fx {
    /// A repository (path contains a space) with one commit.
    pub fn new() -> Fx {
        let fx = Fx::empty();
        fx.write(
            ".gitignore",
            ".env\n*.sqlite3\nnode_modules/\ntarget/\nlocal_data/\ncache_dir/\n",
        );
        fx.write("src/main.rs", "fn main() {}\n");
        fx.git(&fx.repo, &["add", "-A"]);
        fx.git(&fx.repo, &["commit", "-q", "-m", "init"]);
        fx
    }

    /// A repository with no commits.
    pub fn empty() -> Fx {
        let tmp = TempDir::new().unwrap();
        fs::write(tmp.path().join("gitconfig"), "").unwrap();
        let repo = tmp.path().join("my repo");
        fs::create_dir(&repo).unwrap();
        let fx = Fx { tmp, repo };
        fx.git(&fx.repo, &["init", "-q"]);
        fx.git(&fx.repo, &["symbolic-ref", "HEAD", "refs/heads/main"]);
        fx
    }

    pub fn git(&self, dir: &Path, args: &[&str]) -> String {
        let mut c = Command::new("git");
        isolate(&mut c, self.tmp.path());
        c.args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .current_dir(dir);
        let o = c.output().expect("git runs");
        assert!(
            o.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).into_owned()
    }

    pub fn write(&self, rel: &str, content: &str) {
        self.write_in(&self.repo, rel, content.as_bytes());
    }

    pub fn write_in(&self, dir: &Path, rel: &str, content: &[u8]) {
        let p = dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    }

    pub fn tv(&self, dir: &Path, args: &[&str]) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_treevault"));
        isolate(&mut c, self.tmp.path());
        c.args(args).current_dir(dir);
        c.output().expect("treevault runs")
    }

    /// Like `tv` but with extra environment variables.
    pub fn tv_env(&self, dir: &Path, args: &[&str], envs: &[(&str, &Path)]) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_treevault"));
        isolate(&mut c, self.tmp.path());
        c.args(args).current_dir(dir);
        for (k, v) in envs {
            c.env(k, v);
        }
        c.output().expect("treevault runs")
    }

    pub fn scan_json(&self, dir: &Path, args: &[&str]) -> Value {
        let mut a = vec!["scan", "--json"];
        a.extend_from_slice(args);
        let o = self.tv(dir, &a);
        assert!(
            o.status.success(),
            "exit {:?}: {}",
            o.status.code(),
            String::from_utf8_lossy(&o.stderr)
        );
        serde_json::from_slice(&o.stdout).expect("stdout is valid JSON")
    }
}

pub fn finding<'a>(v: &'a Value, wt: usize, path: &str) -> Option<&'a Value> {
    v["worktrees"][wt]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == path)
}

pub fn snapshot(dir: &Path) -> Vec<(PathBuf, u64)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let e = e.unwrap();
            if e.file_name() == ".git" {
                continue;
            }
            let m = e.metadata().unwrap();
            if m.is_dir() {
                stack.push(e.path());
            }
            out.push((e.path(), m.len()));
        }
    }
    out.sort();
    out
}

pub fn make_dir_link(link: &Path, target: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
    #[cfg(windows)]
    {
        Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
}
