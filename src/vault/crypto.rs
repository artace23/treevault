//! Thin wrappers over the `age` crate. TreeVault implements NO cryptography of
//! its own: encryption, key encapsulation and authentication are all `age`'s.
//! SHA-256 (RustCrypto `sha2`) is used only for integrity checks.

use std::io::{self, Read, Write};
use std::iter;

use age::{Decryptor, Encryptor};
use sha2::{Digest, Sha256};

use crate::error::Error;

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Length and SHA-256 (hex) of a stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Digest256 {
    pub len: u64,
    pub sha256: String,
}

pub struct HashingReader<R> {
    inner: R,
    hasher: Sha256,
    count: u64,
}

impl<R: Read> HashingReader<R> {
    pub fn new(inner: R) -> Self {
        HashingReader {
            inner,
            hasher: Sha256::new(),
            count: 0,
        }
    }
    pub fn digest(self) -> Digest256 {
        Digest256 {
            len: self.count,
            sha256: hex(&self.hasher.finalize()),
        }
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        self.count += n as u64;
        Ok(n)
    }
}

pub struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
    count: u64,
}

impl<W: Write> HashingWriter<W> {
    pub fn new(inner: W) -> Self {
        HashingWriter {
            inner,
            hasher: Sha256::new(),
            count: 0,
        }
    }
    pub fn finish(self) -> (W, Digest256) {
        (
            self.inner,
            Digest256 {
                len: self.count,
                sha256: hex(&self.hasher.finalize()),
            },
        )
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.count += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn io_err(context: &str, e: io::Error) -> Error {
    Error::Io {
        context: context.to_string(),
        source: e,
    }
}

/// SHA-256 of everything readable from `src`.
pub fn sha256_reader<R: Read>(src: R) -> io::Result<Digest256> {
    let mut r = HashingReader::new(src);
    io::copy(&mut r, &mut io::sink())?;
    Ok(r.digest())
}

/// Encrypt `src` to `recipient`, streaming into `dst`. Returns the plaintext
/// digest, the ciphertext digest, and the finished writer.
pub fn encrypt_stream<R: Read, W: Write>(
    recipient: &age::pq::Recipient,
    src: R,
    dst: W,
) -> Result<(Digest256, Digest256, W), Error> {
    let encryptor = Encryptor::with_recipients(iter::once(recipient as &dyn age::Recipient))
        .map_err(|e| Error::Vault(format!("cannot encrypt: {e}")))?;
    let mut reader = HashingReader::new(src);
    let mut writer = encryptor
        .wrap_output(HashingWriter::new(dst))
        .map_err(|e| io_err("cannot write encrypted data", e))?;
    io::copy(&mut reader, &mut writer).map_err(|e| io_err("cannot encrypt data", e))?;
    let hashing = writer
        .finish()
        .map_err(|e| io_err("cannot finish encrypted data", e))?;
    let (inner, cipher) = hashing.finish();
    Ok((reader.digest(), cipher, inner))
}

pub fn encrypt_bytes(recipient: &age::pq::Recipient, data: &[u8]) -> Result<Vec<u8>, Error> {
    let (_, _, out) = encrypt_stream(recipient, data, Vec::new())?;
    Ok(out)
}

/// Decrypt `src` with `identity`, streaming plaintext into `sink`; returns the
/// plaintext digest. Any tampering or a wrong key fails here (age authenticates).
pub fn decrypt_stream<R: Read, W: Write>(
    identity: &age::pq::Identity,
    src: R,
    sink: W,
) -> Result<Digest256, Error> {
    let decryptor = Decryptor::new(src)
        .map_err(|e| Error::Vault(format!("not a valid encrypted object: {e}")))?;
    let mut reader = decryptor
        .decrypt(iter::once(identity as &dyn age::Identity))
        .map_err(|e| Error::Vault(format!("cannot decrypt (wrong key or corrupted data): {e}")))?;
    let mut writer = HashingWriter::new(sink);
    io::copy(&mut reader, &mut writer).map_err(|e| {
        Error::Vault(format!(
            "decryption failed (corrupted or tampered data): {e}"
        ))
    })?;
    Ok(writer.finish().1)
}

pub fn decrypt_bytes(identity: &age::pq::Identity, data: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    decrypt_stream(identity, data, &mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_tamper_detection() {
        let id = age::pq::Identity::generate();
        let rec = id.to_public();
        let plain = b"top secret value".repeat(5000);
        let (pd, cd, ct) = encrypt_stream(&rec, &plain[..], Vec::new()).unwrap();
        assert_eq!(pd.len, plain.len() as u64);
        assert_eq!(cd.len, ct.len() as u64);
        assert!(!ct.windows(10).any(|w| w == b"top secret"));
        assert_eq!(decrypt_bytes(&id, &ct).unwrap(), plain);

        // Wrong key fails.
        let other = age::pq::Identity::generate();
        assert!(decrypt_bytes(&other, &ct).is_err());

        // Flipping any byte of the payload is detected.
        let mut bad = ct.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(decrypt_bytes(&id, &bad).is_err());
        let mut bad = ct;
        let mid = bad.len() / 2;
        bad[mid] ^= 1;
        assert!(decrypt_bytes(&id, &bad).is_err());
    }

    #[test]
    fn sha256_known_value() {
        let d = sha256_reader(&b"abc"[..]).unwrap();
        assert_eq!(
            d.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(d.len, 3);
    }
}
