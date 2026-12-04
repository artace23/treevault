//! Independent local vault (v0.2.0).
//!
//! Layout (`<vault>` defaults to a per-user data directory OUTSIDE any repository):
//!
//! ```text
//! <vault>/vault.json            public metadata + the age recipient (public key)
//! <vault>/identity.age          the age private key, encrypted with the passphrase
//! <vault>/snapshots/<id>/       one directory per snapshot (see `snapshot`)
//! ```
//!
//! Model: snapshots are encrypted to the vault's public key, so creating a
//! snapshot needs no passphrase. Decrypting (show, deep verify, future restore)
//! needs the passphrase to unlock `identity.age`. Losing the passphrase makes
//! snapshots permanently unrecoverable. The vault lives on the local disk: it
//! protects against destructive cleanup, NOT against disk failure.

pub(crate) mod anchor;
pub mod crypto;
pub mod restore;
pub mod snapshot;

use std::fs::{self, OpenOptions};
use std::io::{IsTerminal, Read, Write};
use std::iter;
use std::path::{Path, PathBuf};

use age::secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};

use crate::error::Error;
use crate::timeutil;

pub const VAULT_FORMAT: u32 = 1;
pub const MIN_PASSPHRASE_CHARS: usize = 12;
const META_FILE: &str = "vault.json";
const IDENTITY_FILE: &str = "identity.age";
pub const SNAPSHOT_DIR: &str = "snapshots";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultMeta {
    pub format: u32,
    pub created: String,
    pub treevault_version: String,
    /// age (post-quantum hybrid) public key that snapshots are encrypted to.
    pub recipient: String,
    pub identity_file: String,
}

pub struct Vault {
    pub root: PathBuf,
    pub meta: VaultMeta,
    pub recipient: age::pq::Recipient,
}

fn io_err(context: String, source: std::io::Error) -> Error {
    Error::Io { context, source }
}

/// Where the vault lives when `--vault` is not given: `TREEVAULT_HOME`, else a
/// per-user data directory (never inside a repository).
pub fn default_vault_dir() -> Result<PathBuf, Error> {
    if let Some(p) = std::env::var_os("TREEVAULT_HOME").filter(|p| !p.is_empty()) {
        return Ok(PathBuf::from(p));
    }
    let var = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty());
    let dir = if cfg!(windows) {
        var("LOCALAPPDATA").map(|p| PathBuf::from(p).join("TreeVault"))
    } else if cfg!(target_os = "macos") {
        var("HOME").map(|h| PathBuf::from(h).join("Library/Application Support/TreeVault"))
    } else {
        var("XDG_DATA_HOME")
            .map(|p| PathBuf::from(p).join("treevault"))
            .or_else(|| var("HOME").map(|h| PathBuf::from(h).join(".local/share/treevault")))
    };
    dir.ok_or_else(|| {
        Error::Vault(
            "cannot determine the default vault location; pass --vault <DIR> or set TREEVAULT_HOME"
                .into(),
        )
    })
}

pub fn resolve_vault_dir(arg: Option<&Path>) -> Result<PathBuf, Error> {
    match arg {
        Some(p) => Ok(p.to_path_buf()),
        None => default_vault_dir(),
    }
}

/// Create a new file; never overwrites. Secret files are owner-only on Unix.
pub fn write_new(path: &Path, data: &[u8], secret: bool) -> Result<(), Error> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(if secret { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = secret;
    let mut f = opts
        .open(path)
        .map_err(|e| io_err(format!("cannot create {}", path.display()), e))?;
    f.write_all(data)
        .and_then(|()| f.sync_all())
        .map_err(|e| io_err(format!("cannot write {}", path.display()), e))
}

impl Vault {
    /// Create a new vault. `work_factor` overrides the scrypt cost (tests only;
    /// `None` targets about one second per unlock).
    pub fn init(
        root: &Path,
        passphrase: &SecretString,
        work_factor: Option<u8>,
    ) -> Result<Vault, Error> {
        if passphrase.expose_secret().chars().count() < MIN_PASSPHRASE_CHARS {
            return Err(Error::Vault(format!(
                "the passphrase must be at least {MIN_PASSPHRASE_CHARS} characters"
            )));
        }
        let meta_path = root.join(META_FILE);
        if meta_path.exists() || root.join(IDENTITY_FILE).exists() {
            return Err(Error::Vault(format!(
                "a vault already exists at {}; refusing to overwrite it",
                root.display()
            )));
        }
        fs::create_dir_all(root.join(SNAPSHOT_DIR))
            .map_err(|e| io_err(format!("cannot create {}", root.display()), e))?;

        let identity = age::pq::Identity::generate();
        let recipient = identity.to_public();
        let secret_text = identity.to_string();

        let mut scrypt = age::scrypt::Recipient::new(passphrase.clone());
        if let Some(wf) = work_factor {
            scrypt.set_work_factor(wf);
        }
        let encryptor = age::Encryptor::with_recipients(iter::once(&scrypt as &dyn age::Recipient))
            .map_err(|e| Error::Vault(format!("cannot protect the vault key: {e}")))?;
        let mut sealed = Vec::new();
        {
            let mut w = encryptor
                .wrap_output(&mut sealed)
                .map_err(|e| io_err("cannot protect the vault key".into(), e))?;
            w.write_all(secret_text.expose_secret().as_bytes())
                .and_then(|()| w.finish().map(|_| ()))
                .map_err(|e| io_err("cannot protect the vault key".into(), e))?;
        }

        let meta = VaultMeta {
            format: VAULT_FORMAT,
            created: timeutil::iso8601(timeutil::now_unix()),
            treevault_version: env!("CARGO_PKG_VERSION").to_string(),
            recipient: recipient.to_string(),
            identity_file: IDENTITY_FILE.to_string(),
        };
        let meta_json = serde_json::to_vec_pretty(&meta)
            .map_err(|e| Error::Internal(format!("vault metadata: {e}")))?;
        // The identity is written first; `vault.json` marks the vault as initialised.
        write_new(&root.join(IDENTITY_FILE), &sealed, true)?;
        write_new(&meta_path, &meta_json, false)?;
        Ok(Vault {
            root: root.to_path_buf(),
            meta,
            recipient,
        })
    }

    pub fn open(root: &Path) -> Result<Vault, Error> {
        let meta_path = root.join(META_FILE);
        let text = fs::read_to_string(&meta_path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                Error::Vault(format!(
                    "no vault at {}. Create one first with `treevault vault init`",
                    root.display()
                ))
            } else {
                io_err(format!("cannot read {}", meta_path.display()), e)
            }
        })?;
        let meta: VaultMeta = serde_json::from_str(&text)
            .map_err(|e| Error::Vault(format!("{} is not valid: {e}", meta_path.display())))?;
        if meta.format != VAULT_FORMAT {
            return Err(Error::Vault(format!(
                "unsupported vault format {} (this TreeVault supports {VAULT_FORMAT})",
                meta.format
            )));
        }
        let recipient = meta
            .recipient
            .parse::<age::pq::Recipient>()
            .map_err(|e| Error::Vault(format!("the vault's public key is invalid: {e}")))?;
        Ok(Vault {
            root: root.to_path_buf(),
            meta,
            recipient,
        })
    }

    pub fn snapshots_dir(&self) -> PathBuf {
        self.root.join(SNAPSHOT_DIR)
    }

    /// Unlock the private key. A wrong passphrase and a damaged `identity.age`
    /// are indistinguishable by design.
    pub fn unlock(&self, passphrase: &SecretString) -> Result<age::pq::Identity, Error> {
        let path = self.root.join(&self.meta.identity_file);
        let bytes =
            fs::read(&path).map_err(|e| io_err(format!("cannot read {}", path.display()), e))?;
        let bad = |what: &str| {
            Error::Vault(format!(
                "cannot unlock the vault key: wrong passphrase, or {} is damaged ({what})",
                path.display()
            ))
        };
        let decryptor = age::Decryptor::new(&bytes[..]).map_err(|e| bad(&e.to_string()))?;
        let identity = age::scrypt::Identity::new(passphrase.clone());
        let mut reader = decryptor
            .decrypt(iter::once(&identity as &dyn age::Identity))
            .map_err(|e| bad(&e.to_string()))?;
        let mut raw = String::new();
        reader
            .read_to_string(&mut raw)
            .map_err(|e| bad(&e.to_string()))?;
        // The decrypted private key text is wiped from memory when this goes out of scope.
        let text = SecretString::from(raw);
        let key = text
            .expose_secret()
            .trim()
            .parse::<age::pq::Identity>()
            .map_err(bad)?;
        // Make sure the unlocked key really belongs to this vault.
        if key.to_public().to_string() != self.meta.recipient {
            return Err(Error::Vault(
                "the unlocked key does not match this vault's public key (vault files were mixed up)"
                    .into(),
            ));
        }
        Ok(key)
    }
}

/// Read a passphrase from a file, `TREEVAULT_PASSPHRASE`, or an interactive
/// prompt (in that order). Never echoed, never logged.
pub fn read_passphrase(file: Option<&Path>, confirm: bool) -> Result<SecretString, Error> {
    // Every copy of the secret lives in a zeroizing `SecretString` from the moment it
    // is read, including the confirmation entry and the passphrase file contents.
    if let Some(path) = file {
        let text =
            SecretString::from(fs::read_to_string(path).map_err(|e| {
                io_err(format!("cannot read passphrase file {}", path.display()), e)
            })?);
        let first_line = text.expose_secret().lines().next().unwrap_or("");
        if first_line.is_empty() {
            return Err(Error::Vault(format!(
                "passphrase file {} is empty",
                path.display()
            )));
        }
        return Ok(SecretString::from(first_line.to_string()));
    }
    if let Some(v) = std::env::var("TREEVAULT_PASSPHRASE")
        .ok()
        .filter(|v| !v.is_empty())
    {
        return Ok(SecretString::from(v));
    }
    if !std::io::stdin().is_terminal() {
        return Err(Error::Vault(
            "no passphrase available: stdin is not a terminal. Use --passphrase-file <FILE> or set \
             TREEVAULT_PASSPHRASE"
                .into(),
        ));
    }
    let prompt = |msg: &str| -> Result<SecretString, Error> {
        eprint!("{msg}");
        let _ = std::io::stderr().flush();
        let typed = rpassword::read_password()
            .map_err(|e| io_err("cannot read the passphrase".into(), e))?;
        Ok(SecretString::from(typed))
    };
    let first = prompt("Passphrase: ")?;
    if first.expose_secret().is_empty() {
        return Err(Error::Vault("the passphrase must not be empty".into()));
    }
    if confirm {
        let second = prompt("Confirm passphrase: ")?;
        if first.expose_secret() != second.expose_secret() {
            return Err(Error::Vault("the passphrases do not match".into()));
        }
    }
    Ok(first)
}
