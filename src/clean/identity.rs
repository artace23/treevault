//! File identity: what the cleanup plan records about a file so a later step can tell
//! whether it is still the same file.
//!
//! Identity is read from an OPEN handle (not from a path), so it describes the object
//! that was actually opened and hashed.
//!
//! * Unix: device + inode + link count, size, modification time and status-change time.
//!   Device and inode identify the file object; the status-change time moves on any
//!   write, rename or link change, even if a writer restores the modification time.
//! * Windows: on stable Rust the volume serial number, file index and link count are
//!   NOT available (`std` and `cap-std` gate them behind a nightly-only cfg), so only
//!   size, creation time and modification time are recorded. That is **weak** identity:
//!   it is not enough to authorize deletion, and the plan says so (`strong: false`).

use std::fs::{File, Metadata};
use std::io;
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};

/// What is known about one file at one moment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileIdentity {
    /// True when the platform gave a real file-object identity (device + inode).
    pub strong: bool,
    pub device: Option<u64>,
    pub file_id: Option<u64>,
    /// Number of directory entries (hard links) naming this file object, when known.
    pub links: Option<u64>,
    pub size: u64,
    pub modified_secs: Option<i64>,
    pub modified_nanos: Option<u32>,
    /// Unix status-change time (changes on any write, rename or link).
    pub changed_secs: Option<i64>,
    pub changed_nanos: Option<u32>,
    /// Windows creation time (100 ns ticks since 1601).
    pub created_filetime: Option<u64>,
}

fn modified_parts(meta: &Metadata) -> (Option<i64>, Option<u32>) {
    match meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
    {
        Some(d) => (i64::try_from(d.as_secs()).ok(), Some(d.subsec_nanos())),
        None => (None, None),
    }
}

/// Identity of an already-open file, read from its handle.
pub fn of_open_file(file: &File) -> io::Result<FileIdentity> {
    let meta = file.metadata()?;
    Ok(of_metadata(&meta))
}

#[cfg(unix)]
pub fn of_metadata(meta: &Metadata) -> FileIdentity {
    use std::os::unix::fs::MetadataExt;
    let (modified_secs, modified_nanos) = modified_parts(meta);
    FileIdentity {
        strong: true,
        device: Some(meta.dev()),
        file_id: Some(meta.ino()),
        links: Some(meta.nlink()),
        size: meta.len(),
        modified_secs,
        modified_nanos,
        changed_secs: Some(meta.ctime()),
        changed_nanos: u32::try_from(meta.ctime_nsec()).ok(),
        created_filetime: None,
    }
}

#[cfg(windows)]
pub fn of_metadata(meta: &Metadata) -> FileIdentity {
    use std::os::windows::fs::MetadataExt;
    let (modified_secs, modified_nanos) = modified_parts(meta);
    FileIdentity {
        strong: false,
        device: None,
        file_id: None,
        links: None,
        size: meta.len(),
        modified_secs,
        modified_nanos,
        changed_secs: None,
        changed_nanos: None,
        created_filetime: Some(meta.creation_time()),
    }
}

#[cfg(not(any(unix, windows)))]
pub fn of_metadata(meta: &Metadata) -> FileIdentity {
    let (modified_secs, modified_nanos) = modified_parts(meta);
    FileIdentity {
        strong: false,
        device: None,
        file_id: None,
        links: None,
        size: meta.len(),
        modified_secs,
        modified_nanos,
        changed_secs: None,
        changed_nanos: None,
        created_filetime: None,
    }
}

/// What this platform can and cannot establish, shown in every preview.
#[derive(Debug, Clone, Serialize)]
pub struct PlatformSupport {
    pub os: &'static str,
    /// Device + inode style identity is available.
    pub strong_file_identity: bool,
    /// Hard-link counts are available (a hard-linked file is never planned for deletion).
    pub hard_link_detection: bool,
    /// Whether this build can delete anything. Always false in this version.
    pub deletion_available: bool,
    /// Why deletion could not be enabled on this platform even after implementation.
    pub blockers: Vec<&'static str>,
}

pub fn platform_support() -> PlatformSupport {
    if cfg!(unix) {
        PlatformSupport {
            os: std::env::consts::OS,
            strong_file_identity: true,
            hard_link_detection: true,
            deletion_available: false,
            blockers: vec![
                "unlinking removes a NAME, not a verified file object: a verified file must be \
                 moved to a private name first, re-verified, and only then removed (not yet \
                 implemented or approved)",
            ],
        }
    } else {
        PlatformSupport {
            os: std::env::consts::OS,
            strong_file_identity: false,
            hard_link_detection: false,
            deletion_available: false,
            blockers: vec![
                "file identity (volume serial + file index) and link counts are unavailable on \
                 stable Rust without unsafe code or a new dependency",
                "deleting the exact verified file needs a delete-by-handle call that std and \
                 cap-std do not offer",
            ],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_changes_when_the_file_is_replaced_by_one_of_the_same_size() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f");
        std::fs::write(&p, b"AAAA").unwrap();
        let a = of_open_file(&File::open(&p).unwrap()).unwrap();
        let again = of_open_file(&File::open(&p).unwrap()).unwrap();
        assert_eq!(a, again);

        // Replace with a different file object of the same size.
        std::fs::remove_file(&p).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&p, b"BBBB").unwrap();
        let b = of_open_file(&File::open(&p).unwrap()).unwrap();
        assert_eq!(a.size, b.size);
        assert_ne!(a, b, "a same-size substitute must not look identical");
    }
}
