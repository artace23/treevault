use clap::Parser;
use treevault::cli::{Cli, Command};
use treevault::commands;
use treevault::context::Interrupt;
use treevault::error::Error;
use treevault::output::terminal::sanitize_text;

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
    };
    match result {
        Ok(code) => code,
        Err(err) => {
            // Messages may embed Git output or file names: never print raw control characters.
            eprintln!("error: {}", sanitize_text(&err.to_string()));
            match err {
                Error::Interrupted(Interrupt::Cancelled) => 130,
                Error::Interrupted(Interrupt::TimedOut) => 3,
                _ => 1,
            }
        }
    }
}
