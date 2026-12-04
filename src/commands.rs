use std::io::{ErrorKind, Write};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Duration;

use serde::Serialize;

use crate::clean::{self, CleanOptions, Selection};
use crate::cli::{MinImportance, PassphraseArgs, SnapshotCommand, VaultArgs, VaultCommand};
use crate::context::{Interrupt, Progress, ScanContext};
use crate::error::Error;
use crate::model::{Importance, WorktreesReport, SCHEMA_VERSION};
use crate::output::clean_text;
use crate::output::terminal::Style;
use crate::output::vault_text::{self, VaultInitReport};
use crate::output::{json, terminal};
use crate::pathutil;
use crate::scan::{self, ScanOptions};
use crate::vault::restore::{self, RestoreOptions};
use crate::vault::snapshot::{self, CreateOptions, VerifyReport};
use crate::vault::{read_passphrase, resolve_vault_dir, Vault};

/// Exit code when integrity verification finds problems.
pub const EXIT_INTEGRITY: i32 = 4;

fn cwd() -> Result<PathBuf, Error> {
    std::env::current_dir().map_err(|e| Error::Io {
        context: "cannot determine the current directory".to_string(),
        source: e,
    })
}

fn write_stdout(text: &str) {
    let mut out = std::io::stdout().lock();
    if let Err(e) = out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        if e.kind() != ErrorKind::BrokenPipe {
            eprintln!("error: failed to write output: {e}");
        }
    }
}

/// Print `value` as JSON, or the human rendering, to stdout.
fn emit<T: Serialize>(
    json_mode: bool,
    value: &T,
    human: impl FnOnce(&Style) -> String,
) -> Result<(), Error> {
    let text = if json_mode {
        json::render(value)?
    } else {
        human(&Style::detect())
    };
    write_stdout(&text);
    Ok(())
}

/// A context with an optional time limit, a progress line, and Ctrl+C support.
/// The first Ctrl+C asks the operation to stop; a second one exits immediately.
fn interactive_context(timeout_secs: u64) -> ScanContext {
    let timeout = (timeout_secs > 0).then(|| Duration::from_secs(timeout_secs));
    let mut ctx = ScanContext::new(timeout);
    ctx.progress = Progress::detect();
    let flag = ctx.cancel.clone();
    if ctrlc::set_handler(move || {
        if flag.swap(true, Ordering::SeqCst) {
            std::process::exit(130);
        }
    })
    .is_err()
    {
        eprintln!(
            "warning: could not install the Ctrl+C handler; Ctrl+C will exit without a report"
        );
    }
    ctx
}

/// Exit codes: 0 complete, 3 incomplete, 130 cancelled with Ctrl+C.
pub fn scan(
    all: bool,
    json_mode: bool,
    allow_broad_root: bool,
    timeout_secs: u64,
) -> Result<i32, Error> {
    let ctx = interactive_context(timeout_secs);
    let opts = ScanOptions {
        all,
        allow_broad_root,
    };
    let result = scan::scan(&cwd()?, &opts, &ctx);
    ctx.progress.clear();
    let report = result?;
    emit(json_mode, &report, |st| terminal::render_scan(&report, st))?;
    Ok(match report.interrupted {
        Some(Interrupt::Cancelled) => 130,
        _ if !report.complete => 3,
        _ => 0,
    })
}

pub fn worktrees(json_mode: bool) -> Result<i32, Error> {
    let ctx = ScanContext::new(Some(Duration::from_secs(60)));
    let (root, worktrees) = scan::list_worktrees(&cwd()?, &ctx)?;
    let report = WorktreesReport {
        schema_version: SCHEMA_VERSION,
        treevault_version: env!("CARGO_PKG_VERSION"),
        repository_root: pathutil::display(root.to_string_lossy().as_bytes()).0,
        worktrees,
    };
    emit(json_mode, &report, |st| {
        terminal::render_worktrees(&report, st)
    })?;
    Ok(0)
}

// ----------------------------------------------------------------- vault

pub fn vault(command: &VaultCommand) -> Result<i32, Error> {
    match command {
        VaultCommand::Init { vault, pass, json } => vault_init(vault, pass, *json),
    }
}

fn vault_init(args: &VaultArgs, pass: &PassphraseArgs, json_mode: bool) -> Result<i32, Error> {
    let root = resolve_vault_dir(args.vault.as_deref())?;
    let passphrase = read_passphrase(pass.passphrase_file.as_deref(), true)?;
    let vault = Vault::init(&root, &passphrase, None)?;
    let report = VaultInitReport {
        vault: root.display().to_string(),
        format: vault.meta.format,
        created: vault.meta.created.clone(),
        recipient: vault.meta.recipient.clone(),
    };
    emit(json_mode, &report, |st| {
        vault_text::render_vault_init(&report, st)
    })?;
    Ok(0)
}

// -------------------------------------------------------------- snapshots

fn open_vault(args: &VaultArgs) -> Result<Vault, Error> {
    Vault::open(&resolve_vault_dir(args.vault.as_deref())?)
}

fn importance_of(m: MinImportance) -> Importance {
    match m {
        MinImportance::High => Importance::High,
        MinImportance::Medium => Importance::Medium,
        MinImportance::Low => Importance::Low,
    }
}

/// Map an interruption to a clear message and exit code instead of an error.
fn interrupted_exit(i: Interrupt, what: &str) -> i32 {
    eprintln!("{what}: {}", i.describe());
    if i == Interrupt::Cancelled {
        130
    } else {
        3
    }
}

pub fn snapshot(command: &SnapshotCommand) -> Result<i32, Error> {
    match command {
        SnapshotCommand::Create {
            all,
            min_importance,
            max_file_size,
            dry_run,
            allow_broad_root,
            timeout,
            vault,
            json,
        } => {
            let opts = CreateOptions {
                all: *all,
                min_importance: importance_of(*min_importance),
                max_file_size: max_file_size.saturating_mul(1024 * 1024),
                allow_broad_root: *allow_broad_root,
            };
            snapshot_create(&opts, *dry_run, *timeout, vault, *json)
        }
        SnapshotCommand::List { vault, json } => snapshot_list(vault, *json),
        SnapshotCommand::Show {
            id,
            vault,
            pass,
            json,
        } => snapshot_show(id, vault, pass, *json),
        SnapshotCommand::Verify {
            id,
            all,
            deep,
            vault,
            pass,
            json,
        } => snapshot_verify(id.as_deref(), *all, *deep, vault, pass, *json),
    }
}

fn snapshot_create(
    opts: &CreateOptions,
    dry_run: bool,
    timeout_secs: u64,
    vault_args: &VaultArgs,
    json_mode: bool,
) -> Result<i32, Error> {
    let mut ctx = interactive_context(timeout_secs);
    let cwd = cwd()?;
    if dry_run {
        let plan = snapshot::plan(&cwd, opts, &ctx);
        ctx.progress.clear();
        return match plan {
            Err(Error::Interrupted(i)) => Ok(interrupted_exit(i, "dry run stopped")),
            Err(e) => Err(e),
            Ok(plan) => {
                let report = plan.report(opts);
                emit(json_mode, &report, |st| {
                    vault_text::render_plan(&report, st)
                })?;
                Ok(if plan.scan.complete { 0 } else { 3 })
            }
        };
    }
    let vault = open_vault(vault_args)?;
    match snapshot::create(&cwd, &vault, opts, &mut ctx) {
        Err(Error::Interrupted(i)) => Ok(interrupted_exit(
            i,
            "snapshot stopped; no snapshot was created",
        )),
        Err(e) => Err(e),
        Ok(report) => {
            emit(json_mode, &report, |st| {
                vault_text::render_create(&report, st)
            })?;
            Ok(if report.complete { 0 } else { 3 })
        }
    }
}

fn snapshot_list(vault_args: &VaultArgs, json_mode: bool) -> Result<i32, Error> {
    let vault = open_vault(vault_args)?;
    let report = snapshot::list(&vault)?;
    emit(json_mode, &report, |st| {
        vault_text::render_list(&report, st)
    })?;
    Ok(if report.snapshots.iter().any(|s| s.problem.is_some()) {
        EXIT_INTEGRITY
    } else {
        0
    })
}

fn snapshot_show(
    id: &str,
    vault_args: &VaultArgs,
    pass: &PassphraseArgs,
    json_mode: bool,
) -> Result<i32, Error> {
    let vault = open_vault(vault_args)?;
    let (_, dir) = snapshot::resolve(&vault, id)?;
    let identity = vault.unlock(&read_passphrase(pass.passphrase_file.as_deref(), false)?)?;
    let manifest = snapshot::show(&dir, &identity)?;
    emit(json_mode, &manifest, |st| {
        vault_text::render_show(&manifest, st)
    })?;
    Ok(0)
}

#[derive(Serialize)]
struct VerifyOutput<'a> {
    ok: bool,
    deep: bool,
    /// Always false: snapshots are not signed; verification proves integrity, not authorship.
    sender_authenticated: bool,
    snapshots: &'a [VerifyReport],
}

fn snapshot_verify(
    id: Option<&str>,
    all: bool,
    deep: bool,
    vault_args: &VaultArgs,
    pass: &PassphraseArgs,
    json_mode: bool,
) -> Result<i32, Error> {
    let vault = open_vault(vault_args)?;
    let ctx = interactive_context(0);
    let targets: Vec<String> = if all {
        let ids: Vec<String> = snapshot::list(&vault)?
            .snapshots
            .into_iter()
            .map(|s| s.id)
            .collect();
        if ids.is_empty() {
            return Err(Error::Vault("the vault has no snapshots".into()));
        }
        ids
    } else {
        vec![id.unwrap_or("latest").to_string()]
    };
    let identity = if deep {
        Some(vault.unlock(&read_passphrase(pass.passphrase_file.as_deref(), false)?)?)
    } else {
        None
    };
    let mut reports = Vec::new();
    for target in &targets {
        match snapshot::resolve(&vault, target) {
            Ok((sid, dir)) => match snapshot::verify(&sid, &dir, identity.as_ref(), &ctx) {
                Ok(r) => reports.push(r),
                Err(Error::Interrupted(i)) => {
                    return Ok(interrupted_exit(i, "verification stopped"))
                }
                Err(e) => return Err(e),
            },
            // A single explicit id that does not exist is an error; in --all mode a
            // damaged entry becomes a failed report instead of hiding.
            Err(e) if all => reports.push(VerifyReport {
                id: target.clone(),
                deep,
                ok: false,
                objects_checked: 0,
                files_checked: 0,
                snapshot_complete: None,
                problems: vec![e.to_string()],
            }),
            Err(e) => return Err(e),
        }
    }
    ctx.progress.clear();
    let ok = reports.iter().all(|r| r.ok);
    let out = VerifyOutput {
        ok,
        deep,
        sender_authenticated: false,
        snapshots: &reports,
    };
    emit(json_mode, &out, |st| {
        vault_text::render_verify(&reports, st)
    })?;
    Ok(if ok { 0 } else { EXIT_INTEGRITY })
}

// ---------------------------------------------------------------- restore

/// Exit codes: 0 all restored or identical, 3 some files not restored, 4 integrity
/// failure, 130 cancelled with Ctrl+C.
pub fn restore(
    id: &str,
    vault_args: &VaultArgs,
    pass: &PassphraseArgs,
    opts: &RestoreOptions,
    json_mode: bool,
) -> Result<i32, Error> {
    let vault = open_vault(vault_args)?;
    let (sid, dir) = snapshot::resolve(&vault, id)?;
    let identity = vault.unlock(&read_passphrase(pass.passphrase_file.as_deref(), false)?)?;
    let ctx = interactive_context(0);
    let result = restore::restore(&cwd()?, &sid, &dir, &identity, opts, &ctx);
    ctx.progress.clear();
    let report = result?;
    emit(json_mode, &report, |st| {
        vault_text::render_restore(&report, st)
    })?;
    Ok(if report.interrupted == Some(Interrupt::Cancelled) {
        130
    } else if report.corrupt > 0 {
        EXIT_INTEGRITY
    } else if report.ok {
        0
    } else {
        3
    })
}

// ------------------------------------------------------------------ clean

/// Preview a protected cleanup. Never deletes. Exit codes: 0 complete plan, 3 incomplete,
/// 130 cancelled with Ctrl+C.
pub fn clean(
    files: Vec<String>,
    all_worktrees: bool,
    max_file_size_mib: u64,
    allow_broad_root: bool,
    timeout_secs: u64,
    vault_args: &VaultArgs,
    json_mode: bool,
) -> Result<i32, Error> {
    let ctx = interactive_context(timeout_secs);
    let opts = CleanOptions {
        selection: if files.is_empty() {
            Selection::All
        } else {
            Selection::Files(files)
        },
        all_worktrees,
        max_file_size: max_file_size_mib.saturating_mul(1024 * 1024),
        allow_broad_root,
        // Where the vault would live (never created or opened here); its files are never eligible.
        vault_root: resolve_vault_dir(vault_args.vault.as_deref()).ok(),
    };
    let result = clean::plan(&cwd()?, &opts, &ctx);
    ctx.progress.clear();
    match result {
        Err(Error::Interrupted(i)) => Ok(interrupted_exit(i, "cleanup preview stopped")),
        Err(e) => Err(e),
        Ok(plan) => {
            emit(json_mode, &plan, |st| clean_text::render_preview(&plan, st))?;
            Ok(if plan.complete() { 0 } else { 3 })
        }
    }
}
