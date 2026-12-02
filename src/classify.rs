//! Transparent, name-based heuristics. File contents are never read.
//!
//! These are hints about what *might* be worth preserving, not guarantees.
//! In particular, "generated" directories are not guaranteed safe to delete.

use crate::model::{Category, EntryKind, Importance, Origin};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Classification {
    pub category: Category,
    pub importance: Importance,
    pub reason: &'static str,
}

const fn c(category: Category, importance: Importance, reason: &'static str) -> Classification {
    Classification {
        category,
        importance,
        reason,
    }
}

const GENERATED_DIRS: &[&str] = &[
    "node_modules",
    "target",
    "dist",
    "build",
    "out",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".turbo",
    ".cache",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".venv",
    "venv",
    "coverage",
    ".gradle",
    ".parcel-cache",
    ".terraform",
    "pods",
    ".dart_tool",
    ".angular",
    ".eggs",
];

/// `name` must be a lowercase directory base name.
pub fn is_generated_dir(name: &str) -> bool {
    GENERATED_DIRS.contains(&name) || name.ends_with(".egg-info")
}

const SOURCE_EXTS: &[&str] = &[
    "rs", "py", "js", "jsx", "ts", "tsx", "mjs", "cjs", "go", "java", "kt", "kts", "c", "h", "cc",
    "cpp", "hpp", "cs", "rb", "php", "swift", "sh", "bash", "ps1", "sql", "lua", "scala", "dart",
    "vue", "svelte", "html", "css", "scss",
];

const DOC_EXTS: &[&str] = &[
    "md", "markdown", "txt", "rst", "adoc", "org", "pdf", "doc", "docx",
];

const AGENT_DIRS: &[&str] = &[
    ".claude",
    ".cursor",
    ".aider",
    ".windsurf",
    ".codex",
    ".cline",
    ".gemini",
    ".continue",
];

const SECRET_NAMES: &[&str] = &[
    ".envrc",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".git-credentials",
    ".htpasswd",
    "credentials",
    "credentials.json",
    "secrets.json",
    "secrets.yml",
    "secrets.yaml",
    "secrets.toml",
    "terraform.tfstate",
    "terraform.tfstate.backup",
    "service-account.json",
    "serviceaccount.json",
];

const ENV_TEMPLATE_SUFFIXES: &[&str] = &[".example", ".sample", ".template", ".dist", ".defaults"];

fn ext_of(name: &str) -> Option<&str> {
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => Some(ext),
        _ => None,
    }
}

/// Classify a repository-relative, `/`-separated path.
pub fn classify(path: &str, kind: EntryKind, origin: Origin) -> Classification {
    let lower = path.to_lowercase();
    let comps: Vec<&str> = lower.split('/').collect();
    let name = comps.last().copied().unwrap_or("");
    let dirs = &comps[..comps.len().saturating_sub(1)];

    match kind {
        EntryKind::Symlink => {
            return c(
                Category::Other,
                Importance::Low,
                "Symbolic link or junction; not followed or inspected",
            )
        }
        EntryKind::Directory => {
            if origin == Origin::Untracked {
                return c(
                    Category::NestedRepository,
                    Importance::High,
                    "Untracked directory (likely a nested Git repository); its history is not part of this repository",
                );
            }
            if is_generated_dir(name) {
                return c(
                    Category::Generated,
                    Importance::Low,
                    "Common generated directory; usually reproducible, but not guaranteed safe to delete",
                );
            }
            return c(Category::Other, Importance::Low, "Ignored directory");
        }
        EntryKind::File | EntryKind::Other => {}
    }

    let ext = ext_of(name);

    // Secrets
    let is_env = name == ".env"
        || name.ends_with(".env")
        || (name.starts_with(".env.") && !ENV_TEMPLATE_SUFFIXES.iter().any(|s| name.ends_with(s)));
    let in_secret_dir = dirs
        .iter()
        .any(|d| matches!(*d, ".aws" | ".ssh" | ".gnupg"));
    let is_service_account = ext == Some("json")
        && (name.contains("service-account") || name.contains("service_account"));
    if is_env
        || in_secret_dir
        || is_service_account
        || SECRET_NAMES.contains(&name)
        || matches!(ext, Some("tfvars" | "kdbx"))
    {
        return c(
            Category::Secrets,
            Importance::High,
            "Likely contains secrets or credentials (contents are never read)",
        );
    }

    // Keys and certificates
    if matches!(name, "id_rsa" | "id_dsa" | "id_ecdsa" | "id_ed25519")
        || matches!(
            ext,
            Some("pem" | "key" | "p12" | "pfx" | "jks" | "keystore" | "ppk" | "p8")
        )
    {
        return c(
            Category::Certificates,
            Importance::High,
            "Private key, keystore or certificate bundle",
        );
    }
    if matches!(ext, Some("crt" | "cer" | "csr" | "der")) {
        return c(
            Category::Certificates,
            Importance::Medium,
            "Certificate material",
        );
    }

    // Databases
    if name != "thumbs.db"
        && matches!(
            ext,
            Some("sqlite" | "sqlite3" | "db" | "db3" | "mdb" | "sdb")
        )
    {
        return c(Category::Databases, Importance::High, "Local database file");
    }
    if (name.contains(".db") || name.contains(".sqlite"))
        && (name.ends_with("-wal") || name.ends_with("-shm") || name.ends_with("-journal"))
    {
        return c(
            Category::Databases,
            Importance::Medium,
            "Database sidecar file (write-ahead log or journal)",
        );
    }

    // AI-agent files and plans
    let is_plan_doc =
        matches!(ext, Some("md" | "txt")) && (name.starts_with("plan") || dirs.contains(&"plans"));
    if is_plan_doc {
        return c(
            Category::AgentFiles,
            Importance::High,
            "Implementation plan or notes (often AI-generated)",
        );
    }
    if matches!(
        name,
        "claude.md" | "agents.md" | "gemini.md" | ".cursorrules" | ".windsurfrules" | ".clinerules"
    ) || name.starts_with(".aider")
        || dirs.iter().any(|d| AGENT_DIRS.contains(d))
    {
        return c(
            Category::AgentFiles,
            Importance::Medium,
            "Coding-agent instructions or local agent state",
        );
    }

    // Local configuration
    if name.starts_with(".env.") {
        return c(
            Category::LocalConfig,
            Importance::Medium,
            "Environment template; usually harmless but may hold local values",
        );
    }
    if name.contains(".local.")
        || name.ends_with(".local")
        || matches!(
            name,
            "docker-compose.override.yml"
                | "docker-compose.override.yaml"
                | "compose.override.yml"
                | "compose.override.yaml"
                | "local_settings.py"
                | "settings_local.py"
                | "appsettings.development.json"
                | "launchsettings.json"
        )
    {
        return c(
            Category::LocalConfig,
            Importance::Medium,
            "Local machine-specific configuration",
        );
    }
    if dirs.iter().any(|d| matches!(*d, ".vscode" | ".idea")) {
        return c(
            Category::LocalConfig,
            Importance::Low,
            "Editor/IDE local settings",
        );
    }

    // Source and docs
    if let Some(e) = ext {
        if SOURCE_EXTS.contains(&e) {
            return match origin {
                Origin::Untracked => c(
                    Category::Source,
                    Importance::High,
                    "Untracked source file; not in Git history",
                ),
                Origin::Ignored => c(
                    Category::Source,
                    Importance::Medium,
                    "Ignored source file; excluded from Git",
                ),
            };
        }
        if DOC_EXTS.contains(&e) {
            return c(
                Category::Documentation,
                Importance::Medium,
                "Local documentation or notes",
            );
        }
    }

    match origin {
        Origin::Untracked => c(Category::Other, Importance::Low, "Untracked file"),
        Origin::Ignored => c(
            Category::Other,
            Importance::Low,
            "Ignored file; purpose unknown",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cat(path: &str, origin: Origin) -> (Category, Importance) {
        let r = classify(path, EntryKind::File, origin);
        (r.category, r.importance)
    }

    #[test]
    fn sensitive_names() {
        for p in [
            ".env",
            "app/.env.local",
            "prod.env",
            ".ENV",
            ".npmrc",
            "terraform.tfstate",
            "prod.tfvars",
            "keys/Service-Account-prod.json",
            ".aws/config",
            "x/.ssh/known_hosts",
        ] {
            assert_eq!(
                cat(p, Origin::Ignored),
                (Category::Secrets, Importance::High),
                "{p}"
            );
        }
    }

    #[test]
    fn env_templates_are_not_secrets() {
        assert_eq!(
            cat(".env.example", Origin::Untracked),
            (Category::LocalConfig, Importance::Medium)
        );
    }

    #[test]
    fn keys_and_databases() {
        assert_eq!(cat("id_ed25519", Origin::Ignored).0, Category::Certificates);
        assert_eq!(cat("certs/dev.pem", Origin::Ignored).1, Importance::High);
        assert_eq!(cat("certs/ca.crt", Origin::Ignored).1, Importance::Medium);
        assert_eq!(cat("dev.sqlite3", Origin::Ignored).0, Category::Databases);
        assert_eq!(
            cat("data/app.db-wal", Origin::Ignored).1,
            Importance::Medium
        );
        assert_eq!(cat("Thumbs.db", Origin::Ignored).0, Category::Other);
    }

    #[test]
    fn agent_files_and_plans() {
        assert_eq!(
            cat("docs/plans/auth.md", Origin::Untracked),
            (Category::AgentFiles, Importance::High)
        );
        assert_eq!(
            cat("PLAN.md", Origin::Untracked),
            (Category::AgentFiles, Importance::High)
        );
        assert_eq!(
            cat(".claude/settings.local.json", Origin::Ignored),
            (Category::AgentFiles, Importance::Medium)
        );
        assert_eq!(cat("CLAUDE.md", Origin::Untracked).0, Category::AgentFiles);
    }

    #[test]
    fn source_docs_other() {
        assert_eq!(
            cat("src/new.rs", Origin::Untracked),
            (Category::Source, Importance::High)
        );
        assert_eq!(cat("src/new.rs", Origin::Ignored).1, Importance::Medium);
        assert_eq!(
            cat("notes.md", Origin::Untracked).0,
            Category::Documentation
        );
        assert_eq!(cat("blob.bin", Origin::Untracked).1, Importance::Low);
        assert_eq!(
            cat("settings.local.json", Origin::Ignored).0,
            Category::LocalConfig
        );
    }

    #[test]
    fn directories_and_links() {
        let g = classify("node_modules", EntryKind::Directory, Origin::Ignored);
        assert_eq!(g.category, Category::Generated);
        assert!(g.reason.contains("not guaranteed"));
        assert_eq!(
            classify("vendor/x", EntryKind::Directory, Origin::Untracked).category,
            Category::NestedRepository
        );
        assert_eq!(
            classify("a/link", EntryKind::Symlink, Origin::Ignored).category,
            Category::Other
        );
        assert!(is_generated_dir("foo.egg-info"));
    }
}
