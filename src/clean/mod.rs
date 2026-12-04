//! Protected cleanup (v0.4.0, **design phase**): this version contains only the
//! non-destructive planner and preview. Nothing in this module can delete, move or modify a
//! file; see `docs/design/v0.4-protected-cleanup.md` for the architecture, threat model and
//! the blockers that must be resolved before any deletion is implemented.

pub mod identity;
pub mod plan;

pub use plan::{plan, CleanOptions, CleanPlan, Selection};
