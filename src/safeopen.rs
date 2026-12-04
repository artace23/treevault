//! Opening files we only intend to READ, without being tricked into blocking or following
//! links (B5 in `docs/design/v0.4-protected-cleanup.md`).
//!
//! A path checked with `symlink_metadata` can be swapped for a FIFO (or another special
//! object) before it is opened. A plain `open(2)` on a FIFO with no writer blocks forever,
//! so scanning, snapshotting and cleanup planning could hang. We therefore:
//!
//! * Unix: open with `O_NONBLOCK | O_NOFOLLOW`. Opening a FIFO read-only with `O_NONBLOCK`
//!   returns immediately, and a symlink in the final component is refused. The file type is
//!   then verified on the OPEN HANDLE (`fstat`), not on the path, and anything that is not a
//!   regular file is closed and refused. `O_NONBLOCK` has no effect on regular-file reads.
//! * Windows: named pipes and devices cannot be addressed through a directory path, and
//!   `std` opens with `FILE_FLAG_OPEN_REPARSE_POINT` unset; the handle's file type is still
//!   verified after the open and reparse points are checked by the callers via
//!   `symlink_metadata`. The Windows-specific hardening is in the Phase D prototype.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

/// Open `path` read-only and verify, on the handle, that it is a regular file.
pub fn open_regular_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags((OFlags::NONBLOCK | OFlags::NOFOLLOW).bits() as i32);
    }
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file (opened handle is a special object)",
        ));
    }
    Ok(file)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    /// Run `f` on a thread and fail the test (instead of hanging CI) if it does not finish.
    fn within<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(Duration::from_secs(10))
            .expect("open blocked: a FIFO must never hang the open")
    }

    #[test]
    fn a_fifo_is_refused_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("pipe");
        let ok = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success();
        assert!(ok, "mkfifo failed");
        let err = within(move || open_regular_file(&fifo).unwrap_err());
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn a_symlink_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("real"), b"x").unwrap();
        std::os::unix::fs::symlink(dir.path().join("real"), dir.path().join("link")).unwrap();
        assert!(open_regular_file(&dir.path().join("link")).is_err());
    }
}

#[cfg(test)]
mod portable_tests {
    use super::*;

    #[test]
    fn a_regular_file_opens_and_a_directory_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("f");
        std::fs::write(&f, b"hello").unwrap();
        assert!(open_regular_file(&f).is_ok());
        assert!(open_regular_file(dir.path()).is_err());
    }
}
