//! Capability-relative filesystem access for the restore write path.
//!
//! Every operation on the destination goes through an [`Anchor`]: a directory *handle*
//! opened once (the only place an absolute path is followed: the destination root the user or
//! the repository named). Everything beneath it is reached through that handle with
//! `cap-std`, which resolves names relative to the handle and refuses any path that would lead
//! outside it (`..`, absolute paths, and symlinks or junctions pointing out). Replacing a
//! directory with a link *after* the handle was opened therefore cannot redirect a write:
//! the handle keeps referring to the original directory object.
//!
//! Rules this module enforces:
//! - Only **single path components** are accepted (no `/`, `\`, `.`, `..`). Multi-component and
//!   slash-terminated paths are never handed to the resolver (RUSTSEC-2026-0482 concerned a
//!   trailing slash). The caller walks one component at a time.
//! - There is **no absolute-path fallback** in production builds. The `PathBased` backend
//!   exists only under `cfg(test)`, to reproduce the old vulnerable behaviour so the tests
//!   can prove they detect it.
//! - Files are created owner-only on Unix and never overwrite (`create_new`, hard link).
//!
//! What a capability handle does NOT guarantee is documented in SECURITY.md (mount points,
//! the destination root itself, and what happens when a directory is renamed while open).

use std::io::{self, Read, Write};
use std::path::Path;

use cap_std::ambient_authority;
#[cfg(unix)]
use cap_std::fs::OpenOptionsExt;
use cap_std::fs::{Dir, File as CapFile, OpenOptions};

/// Which implementation backs an [`Anchor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Backend {
    /// Handle-relative operations through `cap-std`. The only backend in release builds.
    Capability,
    /// TEST ONLY: plain absolute-path operations, i.e. the vulnerable pre-capability behaviour.
    #[cfg(test)]
    PathBased,
}

/// Lstat-style facts about one directory entry (links are never followed).
#[derive(Debug, Clone, Copy)]
pub(crate) struct EntryMeta {
    pub is_link: bool,
    pub is_dir: bool,
    pub is_file: bool,
    pub len: u64,
}

pub(crate) enum Anchor {
    Cap(Dir),
    #[cfg(test)]
    Path(std::path::PathBuf),
}

pub(crate) enum AnyFile {
    Cap(CapFile),
    #[cfg(test)]
    Std(std::fs::File),
}

impl Read for AnyFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            AnyFile::Cap(f) => f.read(buf),
            #[cfg(test)]
            AnyFile::Std(f) => f.read(buf),
        }
    }
}

impl Write for AnyFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            AnyFile::Cap(f) => f.write(buf),
            #[cfg(test)]
            AnyFile::Std(f) => f.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            AnyFile::Cap(f) => f.flush(),
            #[cfg(test)]
            AnyFile::Std(f) => f.flush(),
        }
    }
}

impl AnyFile {
    pub(crate) fn sync_all(&self) -> io::Result<()> {
        match self {
            AnyFile::Cap(f) => f.sync_all(),
            #[cfg(test)]
            AnyFile::Std(f) => f.sync_all(),
        }
    }

    /// Truncate THIS open file object (never a path), so partial content is not left behind
    /// even if the name can no longer be removed.
    pub(crate) fn set_len(&self, len: u64) -> io::Result<()> {
        match self {
            AnyFile::Cap(f) => f.set_len(len),
            #[cfg(test)]
            AnyFile::Std(f) => f.set_len(len),
        }
    }
}

/// Reject anything that is not exactly one plain path component.
fn single_component(name: &str) -> io::Result<()> {
    let bad = name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0');
    if bad {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "internal error: a single path component is required",
        ));
    }
    Ok(())
}

fn owner_only_new() -> OpenOptions {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    opts
}

impl Anchor {
    /// Open the destination root. This is the single place a path is followed from the
    /// ambient filesystem; everything below it is capability-relative. With `create`, the
    /// directory (and its parents) is created first, as the user explicitly asked for it.
    pub(crate) fn open_root(base: &Path, backend: Backend, create: bool) -> io::Result<Anchor> {
        match backend {
            Backend::Capability => {
                if create {
                    Dir::create_ambient_dir_all(base, ambient_authority())?;
                }
                Dir::open_ambient_dir(base, ambient_authority()).map(Anchor::Cap)
            }
            #[cfg(test)]
            Backend::PathBased => {
                if create {
                    std::fs::create_dir_all(base)?;
                }
                if !std::fs::metadata(base)?.is_dir() {
                    return Err(io::Error::new(io::ErrorKind::NotFound, "not a directory"));
                }
                Ok(Anchor::Path(base.to_path_buf()))
            }
        }
    }

    pub(crate) fn try_clone(&self) -> io::Result<Anchor> {
        match self {
            Anchor::Cap(d) => d.try_clone().map(Anchor::Cap),
            #[cfg(test)]
            Anchor::Path(p) => Ok(Anchor::Path(p.clone())),
        }
    }

    /// Facts about the entry `name` without following it if it is a link.
    pub(crate) fn meta(&self, name: &str) -> io::Result<EntryMeta> {
        single_component(name)?;
        match self {
            Anchor::Cap(d) => {
                let m = d.symlink_metadata(name)?;
                Ok(EntryMeta {
                    is_link: m.file_type().is_symlink(),
                    is_dir: m.is_dir(),
                    is_file: m.is_file(),
                    len: m.len(),
                })
            }
            #[cfg(test)]
            Anchor::Path(p) => {
                let m = std::fs::symlink_metadata(p.join(name))?;
                Ok(EntryMeta {
                    is_link: crate::discover::is_link_like(&m),
                    is_dir: m.is_dir(),
                    is_file: m.is_file(),
                    len: m.len(),
                })
            }
        }
    }

    /// Open the child directory `name` as a new anchor. With the capability backend this
    /// fails if resolving it would leave the anchored tree.
    pub(crate) fn child_dir(&self, name: &str) -> io::Result<Anchor> {
        single_component(name)?;
        match self {
            Anchor::Cap(d) => d.open_dir(name).map(Anchor::Cap),
            #[cfg(test)]
            Anchor::Path(p) => {
                let child = p.join(name);
                if std::fs::metadata(&child)?.is_dir() {
                    Ok(Anchor::Path(child))
                } else {
                    Err(io::Error::new(io::ErrorKind::NotFound, "not a directory"))
                }
            }
        }
    }

    pub(crate) fn create_dir(&self, name: &str) -> io::Result<()> {
        single_component(name)?;
        match self {
            Anchor::Cap(d) => d.create_dir(name),
            #[cfg(test)]
            Anchor::Path(p) => std::fs::create_dir(p.join(name)),
        }
    }

    /// Create a new, empty, owner-only file; fails if anything already exists there.
    pub(crate) fn create_new(&self, name: &str) -> io::Result<AnyFile> {
        single_component(name)?;
        match self {
            Anchor::Cap(d) => d.open_with(name, &owner_only_new()).map(AnyFile::Cap),
            #[cfg(test)]
            Anchor::Path(p) => {
                crate::vault::snapshot::open_new_secret(&p.join(name)).map(AnyFile::Std)
            }
        }
    }

    pub(crate) fn open_read(&self, name: &str) -> io::Result<AnyFile> {
        single_component(name)?;
        match self {
            Anchor::Cap(d) => d.open(name).map(AnyFile::Cap),
            #[cfg(test)]
            Anchor::Path(p) => std::fs::File::open(p.join(name)).map(AnyFile::Std),
        }
    }

    /// Atomic no-clobber placement: fails with `AlreadyExists` if `to` exists.
    pub(crate) fn hard_link(&self, from: &str, to: &str) -> io::Result<()> {
        single_component(from)?;
        single_component(to)?;
        match self {
            Anchor::Cap(d) => d.hard_link(from, d, to),
            #[cfg(test)]
            Anchor::Path(p) => std::fs::hard_link(p.join(from), p.join(to)),
        }
    }

    /// Does the entry `name` still refer to the very file object `file` is open on?
    /// `Ok(None)` means this platform cannot tell (Windows without a stable file-ID API): the
    /// caller must then assume it MAY have been replaced and must not remove it.
    pub(crate) fn entry_is_file(&self, name: &str, file: &AnyFile) -> io::Result<Option<bool>> {
        single_component(name)?;
        #[cfg(unix)]
        {
            let (dev, ino) = match file {
                AnyFile::Cap(f) => {
                    use cap_std::fs::MetadataExt;
                    let m = f.metadata()?;
                    (m.dev(), m.ino())
                }
                #[cfg(test)]
                AnyFile::Std(f) => {
                    use std::os::unix::fs::MetadataExt;
                    let m = f.metadata()?;
                    (m.dev(), m.ino())
                }
            };
            let (edev, eino) = match self {
                Anchor::Cap(d) => {
                    use cap_std::fs::MetadataExt;
                    let m = d.symlink_metadata(name)?;
                    (m.dev(), m.ino())
                }
                #[cfg(test)]
                Anchor::Path(p) => {
                    use std::os::unix::fs::MetadataExt;
                    let m = std::fs::symlink_metadata(p.join(name))?;
                    (m.dev(), m.ino())
                }
            };
            Ok(Some(dev == edev && ino == eino))
        }
        #[cfg(not(unix))]
        {
            let _ = file;
            Ok(None)
        }
    }

    pub(crate) fn remove_file(&self, name: &str) -> io::Result<()> {
        single_component(name)?;
        match self {
            Anchor::Cap(d) => d.remove_file(name),
            #[cfg(test)]
            Anchor::Path(p) => std::fs::remove_file(p.join(name)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_single_plain_components_are_accepted() {
        for bad in ["", ".", "..", "a/b", "a\\b", "/abs", "docs/", "x\0y"] {
            assert!(single_component(bad).is_err(), "{bad:?}");
        }
        for ok in ["a", ".env", "file with space.txt", "файл.py"] {
            assert!(single_component(ok).is_ok(), "{ok:?}");
        }
    }

    /// Directory link (junction on Windows, symlink elsewhere) from `link` to `target`.
    fn make_dir_link(link: &Path, target: &Path) -> bool {
        #[cfg(windows)]
        {
            std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link).is_ok()
        }
    }

    #[test]
    fn the_capability_boundary_refuses_links_that_leave_the_tree() {
        // Independent of any restore policy: the handle itself refuses to resolve a link that
        // points outside, while the test-only path-based backend follows it (the mutation).
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("base");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        assert!(make_dir_link(&base.join("docs"), &outside));

        let cap = Anchor::open_root(&base, Backend::Capability, false).unwrap();
        assert!(
            cap.child_dir("docs").is_err(),
            "capability backend followed an escaping link"
        );
        // The link itself is reported as a link and is never silently followed.
        assert!(cap.meta("docs").unwrap().is_link);

        let path = Anchor::open_root(&base, Backend::PathBased, false).unwrap();
        let followed = path.child_dir("docs").unwrap();
        followed.create_new("escaped.txt").unwrap();
        assert!(
            outside.join("escaped.txt").exists(),
            "the path-based backend should have escaped"
        );
    }

    #[test]
    fn no_clobber_hard_link_never_replaces_an_existing_file() {
        let tmp = tempfile::tempdir().unwrap();
        let a = Anchor::open_root(tmp.path(), Backend::Capability, false).unwrap();
        let mut f = a.create_new("staged.tmp").unwrap();
        f.write_all(b"new").unwrap();
        drop(f);
        std::fs::write(tmp.path().join("exists.txt"), b"user data").unwrap();
        let err = a.hard_link("staged.tmp", "exists.txt").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            std::fs::read(tmp.path().join("exists.txt")).unwrap(),
            b"user data"
        );
        // create_new refuses an existing name too
        assert_eq!(
            a.create_new("exists.txt").err().unwrap().kind(),
            io::ErrorKind::AlreadyExists
        );
        a.hard_link("staged.tmp", "fresh.txt").unwrap();
        assert_eq!(std::fs::read(tmp.path().join("fresh.txt")).unwrap(), b"new");
    }
}
