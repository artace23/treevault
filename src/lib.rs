//! TreeVault: a Git-aware scanner, encrypted snapshot vault and conflict-aware restore.
//!
//! Safety contract (see CLAUDE.md): this crate never deletes user files (`clean` only previews), never replaces an
//! existing file, never follows symlinks/junctions, only runs read-only, supervised Git
//! commands, and reads file contents only for files it snapshots (encrypting them at once).

pub mod classify;
pub mod clean;
pub mod cli;
pub mod commands;
pub mod context;
pub mod discover;
pub mod error;
pub mod git;
pub mod model;
pub mod output;
pub mod pathutil;
pub mod safeopen;
pub mod scan;
pub mod timeutil;
pub mod vault;
