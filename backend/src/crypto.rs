//! Application-level encryption for everything sensitive that hits the database.
//!
//! Everything is sealed with XChaCha20-Poly1305 under a 256-bit key: diary
//! entries with their user's own data key (`vault.rs`); stored passkeys, SSO
//! labels and the outer layer of every wrapped data key with the server key,
//! which never touches the database. Each ciphertext is bound to its row through
//! associated data (e.g. `entry:<user>:<date>`), so encrypted blobs can't be
//! swapped between rows without detection.
//!
//! Layout of a sealed value: `[version: u8 = 1][nonce: 24 bytes][ciphertext+tag]`.

use std::{fs, io::Write, path::Path};

use anyhow::{Context, Result, anyhow, bail};
use argon2::Argon2;
use base64::Engine;
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use rand::{TryRng, rngs::SysRng};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const VERSION: u8 = 1;
const NONCE_LEN: usize = 24;

/// Decrypted data, wiped when dropped.
pub type Plaintext = Zeroizing<Vec<u8>>;

/// A key ready for use, wiped when dropped.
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
        let bytes = Zeroizing::new(
            if s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()) {
                hex::decode(s)?
            } else {
                base64::engine::general_purpose::STANDARD
                    .decode(s)
                    .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(s))
                    .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s))
                    .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s))
                    .context("encryption key is neither valid base64 nor 64 hex characters")?
            },
        );
        Self::from_key(&bytes)
    }

    pub fn encrypt(&self, aad: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; NONCE_LEN];
        fill_random(&mut nonce);
        let nonce = XNonce::from(nonce);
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

    pub fn decrypt(&self, aad: &str, sealed: &[u8]) -> Result<Plaintext> {
        if sealed.len() < 1 + NONCE_LEN + 16 {
            bail!("ciphertext too short");
        }
        if sealed[0] != VERSION {
            bail!("unknown ciphertext version {}", sealed[0]);
        }
        let nonce = XNonce::try_from(&sealed[1..1 + NONCE_LEN])
            .map_err(|_| anyhow!("ciphertext too short"))?;
        self.aead
            .decrypt(
                &nonce,
                Payload {
                    msg: &sealed[1 + NONCE_LEN..],
                    aad: aad.as_bytes(),
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| anyhow!("decryption failed (wrong key or tampered data)"))
    }

    pub fn encrypt_json<T: serde::Serialize>(&self, aad: &str, value: &T) -> Result<Vec<u8>> {
        self.encrypt(aad, &Zeroizing::new(serde_json::to_vec(value)?))
    }

    pub fn decrypt_json<T: serde::de::DeserializeOwned>(
        &self,
        aad: &str,
        sealed: &[u8],
    ) -> Result<T> {
        // Serde's own message quotes the value it stumbled on, and errors get logged.
        serde_json::from_slice(&self.decrypt(aad, sealed)?).map_err(|e| {
            anyhow::anyhow!(
                "decrypted, but not in a shape this version reads ({:?} error at column {})",
                e.classify(),
                e.column()
            )
        })
    }
}

// ---------------------------------------------------------------------------
// Key derivation for per-user data keys (see docs/encryption-design.md)
// ---------------------------------------------------------------------------

/// Fill `buf` from the operating system's random number generator.
fn fill_random(buf: &mut [u8]) {
    SysRng
        .try_fill_bytes(buf)
        .expect("the OS random number generator works");
}

/// `N` random bytes from the OS, wiped when dropped.
pub fn random_secret<const N: usize>() -> Zeroizing<[u8; N]> {
    let mut buf = Zeroizing::new([0u8; N]);
    fill_random(buf.as_mut());
    buf
}

/// HKDF-SHA256 to a 32-byte key-encryption key.
pub fn hkdf_key(ikm: &[u8], salt: &[u8], info: &str) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info.as_bytes(), out.as_mut())
        .expect("32 bytes is a valid HKDF output length");
    out
}

/// Argon2id parameters, stored next to each passphrase unlocker as `m=…,t=…,p=…`
/// so they can be raised later without breaking existing unlockers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl KdfParams {
    /// 64 MiB, 3 passes: about a second on a Raspberry Pi 4. Tests use a cheap
    /// setting so the suite stays fast in debug builds.
    pub const DEFAULT: KdfParams = if cfg!(test) {
        KdfParams {
            m_kib: 256,
            t: 1,
            p: 1,
        }
    } else {
        KdfParams {
            m_kib: 64 * 1024,
            t: 3,
            p: 1,
        }
    };

    pub fn encode(&self) -> String {
        format!("m={},t={},p={}", self.m_kib, self.t, self.p)
    }

    /// Refuses anything malformed, and parameters that a tampered row could
    /// use to exhaust memory or time (over 256 MiB, 16 passes or 4 lanes).
    pub fn decode(s: &str) -> Result<Self> {
        let (mut m, mut t, mut p) = (None, None, None);
        for part in s.split(',') {
            let (k, v) = part
                .split_once('=')
                .ok_or_else(|| anyhow!("bad KDF params"))?;
            let v: u32 = v.parse()?;
            let slot = match k {
                "m" => &mut m,
                "t" => &mut t,
                "p" => &mut p,
                _ => bail!("unknown KDF param {k}"),
            };
            if slot.replace(v).is_some() {
                bail!("repeated KDF param {k}");
            }
        }
        let (Some(m_kib), Some(t), Some(p)) = (m, t, p) else {
            bail!("incomplete KDF params");
        };
        if !(1..=256 * 1024).contains(&m_kib) || !(1..=16).contains(&t) || !(1..=4).contains(&p) {
            bail!("KDF params out of range: {s}");
        }
        Ok(KdfParams { m_kib, t, p })
    }
}

/// Argon2id of a passphrase. Slow on purpose: call it from a blocking thread.
pub fn argon2id(passphrase: &[u8], salt: &[u8], params: KdfParams) -> Result<Zeroizing<[u8; 32]>> {
    let argon = Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::new(params.m_kib, params.t, params.p, Some(32))
            .map_err(|e| anyhow!("argon2 params: {e}"))?,
    );
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(passphrase, salt, out.as_mut())
        .map_err(|e| anyhow!("argon2: {e}"))?;
    Ok(out)
}

/// Crockford base32 (no padding), used for recovery codes.
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// 20 bytes → 32 characters in groups of four: `XXXX-XXXX-…`.
pub fn encode_recovery_code(bytes: &[u8; 20]) -> Zeroizing<String> {
    let mut chars = Zeroizing::new(String::with_capacity(39));
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            if !chars.is_empty() && chars.len() % 5 == 4 {
                chars.push('-');
            }
            chars.push(CROCKFORD[((acc >> bits) & 31) as usize] as char);
        }
    }
    chars
}

/// Parse a recovery code, ignoring case, dashes and spaces and accepting the
/// usual look-alikes (O→0, I/L→1). `None` if it isn't 32 valid characters.
pub fn decode_recovery_code(code: &str) -> Option<Zeroizing<[u8; 20]>> {
    let mut out = Zeroizing::new([0u8; 20]);
    let (mut acc, mut bits, mut n, mut i) = (0u32, 0u32, 0usize, 0usize);
    for c in code.chars() {
        let c = match c.to_ascii_uppercase() {
            '-' | ' ' => continue,
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        };
        let v = CROCKFORD.iter().position(|&x| x as char == c)? as u32;
        n += 1;
        if n > 32 {
            return None;
        }
        acc = ((acc << 5) | v) & 0xFFFF;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out[i] = (acc >> bits) as u8;
            i += 1;
        }
    }
    (n == 32).then_some(out)
}

/// A random, URL-safe token with `bytes` bytes of entropy.
pub fn random_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    fill_random(&mut buf);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

/// Tokens (sessions, API keys) are high-entropy, so a plain SHA-256 is enough
/// to make a leaked database useless for logging in.
pub fn sha256_hex(input: &str) -> String {
    hex::encode(Sha256::digest(input.as_bytes()))
}

/// Constant-time-ish equality for short secrets (the setup token, the single
/// sign-on `state`). Keys are never compared: the AEAD tag decides.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Write a fresh 32-byte key (base64) to `path`, readable only by its owner (0400).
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
    let key = random_secret::<32>();
    let mut encoded = Zeroizing::new(String::with_capacity(45));
    base64::engine::general_purpose::STANDARD.encode_string(key.as_ref(), &mut encoded);
    encoded.push('\n');

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o400);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    f.write_all(encoded.as_bytes())?;
    f.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_aad_binding() {
        let c = Cipher::from_key(&[7u8; 32]).unwrap();
        let sealed = c.encrypt("entry:a:2026-01-01", b"hello").unwrap();
        assert_eq!(*c.decrypt("entry:a:2026-01-01", &sealed).unwrap(), b"hello");
        assert!(c.decrypt("entry:a:2026-01-02", &sealed).is_err());
        let other = Cipher::from_key(&[8u8; 32]).unwrap();
        assert!(other.decrypt("entry:a:2026-01-01", &sealed).is_err());
    }

    #[test]
    fn recovery_codes_roundtrip() {
        let bytes = [0xA5u8; 20];
        let code = encode_recovery_code(&bytes);
        assert_eq!(code.len(), 39);
        assert_eq!(code.matches('-').count(), 7);
        assert_eq!(*decode_recovery_code(&code).unwrap(), bytes);
        // Case, spacing and look-alikes don't matter.
        let sloppy = code.to_lowercase().replace('-', " ").replace('0', "o");
        assert_eq!(*decode_recovery_code(&sloppy).unwrap(), bytes);
        let random = random_secret::<20>();
        assert_eq!(
            *decode_recovery_code(&encode_recovery_code(&random)).unwrap(),
            *random
        );
        assert!(decode_recovery_code(&code[..30]).is_none());
        assert!(decode_recovery_code(&format!("{}A", &code[..])).is_none());
        assert!(decode_recovery_code("UUUU").is_none());
    }

    #[test]
    fn kdf_params_and_derivation() {
        let p = KdfParams::DEFAULT;
        assert_eq!(KdfParams::decode(&p.encode()).unwrap(), p);
        for bad in [
            "",
            "m=1,t=1",
            "m=1,t=1,p=1,p=1",
            "m=1,t=1,p=1,x=1",
            "m=0,t=1,p=1",
            "m=1,t=0,p=1",
            "m=1,t=1,p=0",
            "m=262145,t=1,p=1",
            "m=1,t=17,p=1",
            "m=1,t=1,p=5",
            "m=4294967296,t=1,p=1",
        ] {
            assert!(KdfParams::decode(bad).is_err(), "{bad}");
        }
        assert!(KdfParams::decode("m=262144,t=16,p=4").is_ok());
        let cheap = KdfParams {
            m_kib: 64,
            t: 1,
            p: 1,
        };
        let a = argon2id(b"correct horse", b"saltsaltsaltsalt", cheap).unwrap();
        let b = argon2id(b"correct horse", b"saltsaltsaltsalt", cheap).unwrap();
        let c = argon2id(b"correct horsf", b"saltsaltsaltsalt", cheap).unwrap();
        assert_eq!(*a, *b);
        assert_ne!(*a, *c);
        assert_ne!(*hkdf_key(&*a, b"s", "x"), *hkdf_key(&*a, b"s", "y"));
    }

    #[test]
    fn key_files_are_private_and_never_overwritten() {
        let dir = std::env::temp_dir().join(format!("tidemark-key-{}", uuid::Uuid::new_v4()));
        let path = dir.join("server.key");
        generate_key_file(&path).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.len(), 45);
        assert!(Cipher::from_encoded(&text).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o400
            );
        }
        assert!(generate_key_file(&path).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn parses_hex_and_base64() {
        assert!(Cipher::from_encoded(&"ab".repeat(32)).is_ok());
        let b64 = base64::engine::general_purpose::STANDARD.encode([1u8; 32]);
        assert!(Cipher::from_encoded(&b64).is_ok());
        assert!(Cipher::from_encoded("short").is_err());
    }
}
