//! Realistic project layouts, built in disposable repositories.
//! Each fixture mimics how the toolchain's own `.gitignore` behaves.

use std::fs;
use std::time::Instant;

use serde_json::Value;

mod common;
use common::*;

fn commit(fx: &Fx) {
    fx.git(&fx.repo, &["add", "-A"]);
    fx.git(&fx.repo, &["commit", "-q", "-m", "fixture"]);
}

fn paths(v: &Value, wt: usize) -> Vec<String> {
    v["worktrees"][wt]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap().to_string())
        .collect()
}

fn importance(v: &Value, path: &str) -> String {
    finding(v, 0, path).unwrap_or_else(|| panic!("{path} not reported"))["importance"]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn nextjs_project() {
    let fx = Fx::empty();
    fx.write(
        ".gitignore",
        "node_modules/\n.next/\nout/\n.env*.local\n.env\n*.tsbuildinfo\n",
    );
    fx.write("package.json", "{\"name\":\"app\"}\n");
    fx.write(
        "pages/index.tsx",
        "export default function P(){return null}\n",
    );
    commit(&fx);
    for i in 0..200 {
        fx.write(&format!("node_modules/dep{}/index.js", i % 20), "x");
        fx.write(&format!(".next/cache/chunk{i}.js"), "x");
    }
    fx.write(".env.local", "NEXTAUTH_SECRET=abc\n");
    fx.write(".env", "DATABASE_URL=sqlite:./dev.db\n");
    fx.write(
        "pages/draft.tsx",
        "export default function D(){return null}\n",
    );
    fx.write("docs/PLAN.md", "# plan\n");

    let v = fx.scan_json(&fx.repo, &[]);
    assert_eq!(v["complete"], true);
    assert_eq!(importance(&v, ".env.local"), "high");
    assert_eq!(importance(&v, ".env"), "high");
    assert_eq!(importance(&v, "pages/draft.tsx"), "high");
    assert_eq!(
        finding(&v, 0, "docs/PLAN.md").unwrap()["category"],
        "agent_files"
    );
    for dir in ["node_modules", ".next"] {
        assert_eq!(
            finding(&v, 0, dir).unwrap()["category"],
            "generated",
            "{dir}"
        );
    }
    assert!(paths(&v, 0).iter().all(|p| !p.contains("chunk")));
}

#[test]
fn python_project() {
    let fx = Fx::empty();
    fx.write(
        ".gitignore",
        ".venv/\n__pycache__/\n*.pyc\n.pytest_cache/\n.env\n*.sqlite3\ndist/\n*.egg-info/\n",
    );
    fx.write("app/main.py", "print('hi')\n");
    commit(&fx);
    fx.write(".venv/lib/python3/site.py", "x");
    fx.write("app/__pycache__/main.cpython-312.pyc", "x");
    fx.write(".pytest_cache/v/cache/lastfailed", "{}");
    fx.write("mypkg.egg-info/PKG-INFO", "x");
    fx.write(".env", "SECRET_KEY=x\n");
    fx.write_in(&fx.repo, "db.sqlite3", &[0u8, 1, 2, 3, 255]);
    fx.write("scripts/migrate.py", "x");

    let v = fx.scan_json(&fx.repo, &[]);
    assert_eq!(v["complete"], true);
    assert_eq!(importance(&v, ".env"), "high");
    assert_eq!(
        finding(&v, 0, "db.sqlite3").unwrap()["category"],
        "databases"
    );
    assert_eq!(importance(&v, "scripts/migrate.py"), "high");
    for dir in [
        ".venv",
        ".pytest_cache",
        "mypkg.egg-info",
        "app/__pycache__",
    ] {
        assert_eq!(
            finding(&v, 0, dir).unwrap()["category"],
            "generated",
            "{dir}"
        );
    }
}

#[test]
fn rust_project() {
    let fx = Fx::empty();
    fx.write(".gitignore", "/target\n.env\n*.db\n");
    fx.write("Cargo.toml", "[package]\nname=\"x\"\nversion=\"0.1.0\"\n");
    fx.write("src/main.rs", "fn main(){}\n");
    commit(&fx);
    for i in 0..300 {
        fx.write(&format!("target/debug/deps/lib{i}.rlib"), "x");
    }
    fx.write(".env", "TOKEN=x\n");
    fx.write_in(&fx.repo, "local.db", &[7u8; 64]);
    fx.write("src/experiment.rs", "// wip\n");
    fx.write("src/main.rs", "fn main(){ println!(); }\n"); // modified tracked

    let v = fx.scan_json(&fx.repo, &[]);
    assert_eq!(v["complete"], true);
    assert_eq!(finding(&v, 0, "target").unwrap()["category"], "generated");
    assert_eq!(importance(&v, "local.db"), "high");
    assert_eq!(importance(&v, "src/experiment.rs"), "high");
    assert_eq!(
        v["worktrees"][0]["tracked_changes"][0]["path"],
        "src/main.rs"
    );
}

#[test]
fn monorepo_with_nested_ignores() {
    let fx = Fx::empty();
    fx.write(".gitignore", "node_modules/\n");
    fx.write("packages/a/.gitignore", ".env\ndist/\n");
    fx.write("packages/b/.gitignore", "*.sqlite\n");
    fx.write("apps/web/.gitignore", ".next/\n.env.local\n");
    for p in [
        "packages/a/src/i.ts",
        "packages/b/src/i.ts",
        "apps/web/src/i.ts",
    ] {
        fx.write(p, "export {}\n");
    }
    commit(&fx);
    fx.write("node_modules/.pnpm/x/index.js", "x");
    fx.write("packages/a/node_modules/y/index.js", "x");
    fx.write("packages/a/.env", "A=1\n");
    fx.write("packages/a/dist/out.js", "x");
    fx.write_in(&fx.repo, "packages/b/cache.sqlite", &[1u8; 32]);
    fx.write("apps/web/.next/server/app.js", "x");
    fx.write("apps/web/.env.local", "B=2\n");
    fx.write("apps/web/src/new-page.tsx", "x");

    let v = fx.scan_json(&fx.repo, &[]);
    assert_eq!(v["complete"], true);
    assert_eq!(importance(&v, "packages/a/.env"), "high");
    assert_eq!(importance(&v, "apps/web/.env.local"), "high");
    assert_eq!(
        finding(&v, 0, "packages/b/cache.sqlite").unwrap()["category"],
        "databases"
    );
    assert_eq!(importance(&v, "apps/web/src/new-page.tsx"), "high");
    for dir in [
        "node_modules",
        "packages/a/node_modules",
        "packages/a/dist",
        "apps/web/.next",
    ] {
        assert_eq!(
            finding(&v, 0, dir).unwrap()["category"],
            "generated",
            "{dir}"
        );
    }
}

#[test]
fn worktrees_with_sqlite_and_env_files() {
    let fx = Fx::new();
    let wt = fx.tmp.path().join("feature-wt");
    fx.git(
        &fx.repo,
        &[
            "worktree",
            "add",
            "-q",
            wt.to_str().unwrap(),
            "-b",
            "feature/login",
        ],
    );
    fx.write_in(&wt, ".env", b"K=1\n");
    fx.write_in(&wt, "dev.sqlite3", &[9u8; 128]);
    fx.write_in(&wt, "notes/ideas.md", b"# ideas\n");

    let v = fx.scan_json(&fx.repo, &["--all"]);
    assert_eq!(v["complete"], true);
    let idx = v["worktrees"]
        .as_array()
        .unwrap()
        .iter()
        .position(|w| w["branch"] == "feature/login")
        .unwrap();
    let wt_paths = paths(&v, idx);
    for p in [".env", "dev.sqlite3", "notes/ideas.md"] {
        assert!(wt_paths.contains(&p.to_string()), "missing {p}");
    }
    assert_eq!(v["summary"]["high"], 2);
}

#[test]
fn large_generated_directories_are_fast_and_not_walked() {
    let fx = Fx::new();
    for i in 0..4000 {
        fx.write(&format!("node_modules/pkg{}/lib/f{i}.js", i % 100), "x");
    }
    for i in 0..1000 {
        fx.write(&format!("target/debug/d{}/o{i}.o", i % 10), "x");
    }
    let start = Instant::now();
    let v = fx.scan_json(&fx.repo, &[]);
    let elapsed = start.elapsed();
    eprintln!("scan of 5000 ignored files took {elapsed:?}");
    assert_eq!(v["complete"], true);
    assert_eq!(paths(&v, 0).len(), 2);
    assert!(
        elapsed.as_secs() < 30,
        "scan unexpectedly slow: {elapsed:?}"
    );
}

#[test]
fn unusual_file_names_and_nested_repositories() {
    let fx = Fx::new();
    let names = [
        "-leading-dash.txt",
        "--double-dash.md",
        "#hash.md",
        "[brackets].txt",
        "'single quotes'.txt",
        "two  spaces.md",
        "emoji-😀.md",
        "ünï cödé/файл.py",
        ".hidden/.env",
        "very-long-name-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.txt",
    ];
    for n in names {
        fx.write(n, "x");
    }
    let nested = fx.repo.join("third_party/lib");
    fs::create_dir_all(&nested).unwrap();
    fx.git(&nested, &["init", "-q"]);
    fx.write("third_party/lib/readme.txt", "x");

    let v = fx.scan_json(&fx.repo, &[]);
    assert_eq!(v["complete"], true);
    for n in names {
        assert!(finding(&v, 0, n).is_some(), "missing {n}");
    }
    assert_eq!(importance(&v, ".hidden/.env"), "high");
    assert_eq!(
        finding(&v, 0, "third_party/lib").unwrap()["category"],
        "nested_repository"
    );
    // Human output survives unusual names too.
    let o = fx.tv(&fx.repo, &["scan"]);
    assert!(o.status.success());
}
