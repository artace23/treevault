//! Conversions between raw Git path bytes and Rust paths/strings.

use std::path::PathBuf;

/// Convert raw bytes (as emitted by Git) into a filesystem path.
/// On Unix this is lossless; on Windows Git emits UTF-8.
#[cfg(unix)]
pub fn bytes_to_path(bytes: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    PathBuf::from(std::ffi::OsStr::from_bytes(bytes))
}

#[cfg(not(unix))]
pub fn bytes_to_path(bytes: &[u8]) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(bytes).into_owned())
}

/// Display form of a path plus whether non-UTF-8 bytes were replaced.
pub fn display(bytes: &[u8]) -> (String, bool) {
    match std::str::from_utf8(bytes) {
        Ok(s) => (s.to_owned(), false),
        Err(_) => (String::from_utf8_lossy(bytes).into_owned(), true),
    }
}
