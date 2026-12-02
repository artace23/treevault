use clap::Parser;
use treevault::cli::{Cli, Command};
use treevault::commands;
use treevault::context::Interrupt;
use treevault::error::Error;
use treevault::output::terminal::sanitize_text;
use treevault::vault::restore::RestoreOptions;

fn main() {
    std::process::exit(run());
}

fn run() -> i32 {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Scan {
            all,
            json,
            allow_broad_root,
            timeout,
        } => commands::scan(all, json, allow_broad_root, timeout),
        Command::Worktrees { json } => commands::worktrees(json),
        Command::Vault { command } => commands::vault(&command),
        Command::Snapshot { command } => commands::snapshot(&command),
        Command::Restore {
            id,
            files,
            worktree,
            to,
            overwrite,
            dry_run,
            vault,
            pass,
            json,
        } => commands::restore(
            &id,
            &vault,
            &pass,
            &RestoreOptions {
                files,
                worktree,
                to,
                overwrite,
                dry_run,
            },
            json,
        ),
    };
    match result {
        Ok(code) => code,
        Err(err) => {
            // Messages may embed Git output or file names: never print raw control characters.
            eprintln!("error: {}", sanitize_text(&err.to_string()));
            match err {
                Error::Interrupted(Interrupt::Cancelled) => 130,
                Error::Interrupted(Interrupt::TimedOut) => 3,
                Error::Integrity(_) => commands::EXIT_INTEGRITY,
                _ => 1,
            }
        }
    }
}
