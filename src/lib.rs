//! TreeVault v0.1.0: a read-only, Git-aware scanner.
//!
//! Safety contract (see CLAUDE.md): this crate never modifies, moves or deletes
//! user files, never reads file contents, never follows symlinks/junctions,
//! and only runs read-only, supervised Git commands.

pub mod classify;
pub mod cli;
pub mod commands;
pub mod context;
pub mod discover;
pub mod error;
pub mod git;
pub mod model;
pub mod output;
pub mod pathutil;
pub mod scan;
pub mod timeutil;
pub mod vault;
