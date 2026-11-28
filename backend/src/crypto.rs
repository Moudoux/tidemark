//! Application-level encryption for everything sensitive that hits the database.
//!
//! Every diary entry and every stored passkey is sealed with XChaCha20-Poly1305
//! using a 256-bit master key that never touches the database. Each ciphertext is
//! bound to its row through associated data (e.g. `entry:<user>:<date>`), so
//! encrypted blobs can't be swapped between rows without detection.
//!
//! Layout of a sealed value: `[version: u8 = 1][nonce: 24 bytes][ciphertext+tag]`.

use std::{fs, io::Write, path::Path};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use chacha20poly1305::{
    AeadCore, XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, OsRng, Payload},
};
use rand::RngCore;
use sha2::{Digest, Sha256};

const VERSION: u8 = 1;
const NONCE_LEN: usize = 24;

#[derive(Clone)]
pub struct Cipher {
    aead: XChaCha20Poly1305,
}

impl Cipher {
    pub fn from_key(key: &[u8]) -> Result<Self> {
        if key.len() != 32 {
            bail!(
                "encryption key must be exactly 32 bytes (got {})",
                key.len()
            );
        }
        Ok(Self {
            aead: XChaCha20Poly1305::new_from_slice(key).map_err(|_| anyhow!("invalid key"))?,
        })
    }

    /// Parse a key given as base64 (standard or URL-safe) or as 64 hex characters.
    pub fn from_encoded(encoded: &str) -> Result<Self> {
        let s = encoded.trim();
        let bytes = if s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()) {
            hex::decode(s)?
        } else {
            base64::engine::general_purpose::STANDARD
                .decode(s)
                .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(s))
                .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s))
                .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s))
                .context("encryption key is neither valid base64 nor 64 hex characters")?
        };
        Self::from_key(&bytes)
    }

    pub fn encrypt(&self, aad: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
        let ct = self
            .aead
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| anyhow!("encryption failed"))?;
        let mut out = Vec::with_capacity(1 + NONCE_LEN + ct.len());
        out.push(VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn decrypt(&self, aad: &str, sealed: &[u8]) -> Result<Vec<u8>> {
        if sealed.len() < 1 + NONCE_LEN + 16 {
            bail!("ciphertext too short");
        }
        if sealed[0] != VERSION {
            bail!("unknown ciphertext version {}", sealed[0]);
        }
        let nonce = XNonce::from_slice(&sealed[1..1 + NONCE_LEN]);
        self.aead
            .decrypt(
                nonce,
                Payload {
                    msg: &sealed[1 + NONCE_LEN..],
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| anyhow!("decryption failed (wrong key or tampered data)"))
    }

    pub fn encrypt_json<T: serde::Serialize>(&self, aad: &str, value: &T) -> Result<Vec<u8>> {
        self.encrypt(aad, &serde_json::to_vec(value)?)
    }

    pub fn decrypt_json<T: serde::de::DeserializeOwned>(
        &self,
        aad: &str,
        sealed: &[u8],
    ) -> Result<T> {
        Ok(serde_json::from_slice(&self.decrypt(aad, sealed)?)?)
    }
}

/// A random, URL-safe token with `bytes` bytes of entropy.
pub fn random_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

/// Tokens (sessions, API keys) are high-entropy, so a plain SHA-256 is enough
/// to make a leaked database useless for logging in.
pub fn sha256_hex(input: &str) -> String {
    hex::encode(Sha256::digest(input.as_bytes()))
}

/// Constant-time-ish equality for short secrets.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Write a fresh 32-byte key (base64) to `path` with 0600 permissions.
/// Refuses to overwrite an existing file. The key is never printed.
pub fn generate_key_file(path: &Path) -> Result<()> {
    if path.exists() {
        bail!(
            "{} already exists; refusing to overwrite a key",
            path.display()
        );
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    let encoded = base64::engine::general_purpose::STANDARD.encode(key);

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    writeln!(f, "{encoded}")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_aad_binding() {
        let c = Cipher::from_key(&[7u8; 32]).unwrap();
        let sealed = c.encrypt("entry:a:2026-01-01", b"hello").unwrap();
        assert_eq!(c.decrypt("entry:a:2026-01-01", &sealed).unwrap(), b"hello");
        assert!(c.decrypt("entry:a:2026-01-02", &sealed).is_err());
        let other = Cipher::from_key(&[8u8; 32]).unwrap();
        assert!(other.decrypt("entry:a:2026-01-01", &sealed).is_err());
    }

    #[test]
    fn parses_hex_and_base64() {
        assert!(Cipher::from_encoded(&"ab".repeat(32)).is_ok());
        let b64 = base64::engine::general_purpose::STANDARD.encode([1u8; 32]);
        assert!(Cipher::from_encoded(&b64).is_ok());
        assert!(Cipher::from_encoded("short").is_err());
    }
}
