//! A software passkey for tests: it answers the server's WebAuthn options the
//! way a browser and authenticator would, PRF output included, so the passkey
//! paths can be tested through the real router.

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{KeyPair, RSA_PKCS1_SHA256, RsaKeyPair},
};
use base64::Engine;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::crypto::hkdf_key;

/// Made for these tests and used nowhere else.
const TEST_RSA_KEY: &str = "\
-----BEGIN RSA PRIVATE KEY-----
MIIEogIBAAKCAQEAwhXyxdH7xFKLekmf7fG6EgCtnJ3FCz6bPFMJ4yGqFLe/iw7N
It/jUVtmo9rz1ce5Hu8Q4C0/TOn1lm8jYj3q9sMOMT0tooSxq0NEA8h7/6FxCH+7
sno8SW54MaxcKOcxcVYNKv5jbHRBa7ipKQW3rrbkzMMpuPj//OuvhBRsFnvFi2jh
91PShflyWTP2ZdKW0IKJGxivkRgk82/6QeQpC07D+wVHHq8Q4GwZb+cz5pykkfoM
9/wmx1pNsOgLk3kVttzSUWBjpoQRTrERwwTxh7KHX6zQqMWdpQ0EznoiKbgi/Vzm
fx2wIrPHkUPRbLIF4IHcouoHkH2BKJrqNAINHQIDAQABAoIBAEasJ1LRO5QpWpCU
7p9+PfsANDerW2zUx0IYGqmSQJR6tEy2fwwL6oJdfep8d/2IVGhnNQXsc/hV2Q+G
OKQ1V7GzJR/Y3x0mpGtwevvFrSFQcBBgMsCysfErQKkV0hky1lYmt3TIXPvI+Wl4
PGCrrE76WiYVisPIJ665Q5gct58XoGFjbdBqvbh+0CQJjOCuexarlbH3tILzbG/q
+DqIN4fI+NyeIAmP1W/i7dB0ES4IY8sdJiV2W+o7YTD0ZciRLxPnlPE2AOSco06U
eImZr/JEU6XkCmPPQHRPLC3oHY7vkRaN6Mw7vzIY7lHIOEXwoMngDZUjgz+D1+JI
CJjafCECgYEA42XeQTSaFhfbjemsVJ8IpzJ4SKsuSg05NOfY6xKa9b4tKtUCeR1U
8hU61JAgWeJ3bhNv1PKbsajahzPaKqD9k25+aCf4KlE3ds0LAX4bv8/wpSaL4zT7
60SMJdJnEB0f/mH+HBqY326f2QGhBMRIUE5ZXCf7nxmDTXBikFpBkWcCgYEA2n9w
jB9noGsQf2U2m77FhM1tPaGiESA8JPXMWgvWb/nLg6Iz7e787k8B69fGfabXsrk6
/mhzPLqyzSLMPX5LMj6DkMWnMWjkgVOm2GvZYwWMyKAHm5T7gyNRaFPSaUCLyOLI
cQgK1CjKjTZmMFBwKMzDlXNIFd+v43+UfYrDxtsCf1fwDQMqVGw2zbETrJEM70u5
OMrhaAU7F+RdxIUjrMlbwhvORCaSMUds7lNFaT1ZVtY6rgSrzYnmwpuGcdgKagWZ
tUiSLGYxAkHvCVKKcjC7OVSkk3RKCSHyYEBAHZsdqEG3o406u+Or5CUHfD1bqptj
sSryS1w7gYtw6qzoOnMCgYEAzqiuqLmjZ8UcC4KNje14IE20PxC7mvskJ8kcCScd
ITfgV5Z5C1h5fmTX6lth78J4TSCJPctJA22KZB+/kYH8WX9rLOjlZART7EZUjmoj
aFb9e1xxFaRp5vTmsIhngQl9rPlioBX9OAGE4t9K8/OAwfY6Hwa0bYvubnxi1AMF
fPUCgYEA4a49HCC9Gi8NGf1exfR7Intz2Dgb3/bm+EK94XdZdBQpbX9oQ5r1EMip
43Mrk7TmMZedr4hMemXWxx6KSCwnd1xONHYr8Hxwex4RGXIHB4MAEB3Jtxn8ym6d
mke2IbPq40FgRbfdF1fjcT+bHqRDzq1fGHHItJOPCEWfbuytQC0=
-----END RSA PRIVATE KEY-----
";

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

pub fn unb64(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .unwrap()
}

/// A CBOR byte string of up to 65535 bytes.
fn cbor_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.push(0x59);
    out.extend_from_slice(&(b.len() as u16).to_be_bytes());
    out.extend_from_slice(b);
}

pub struct SoftPasskey {
    pub cred_id: Vec<u8>,
    /// The public key in COSE form.
    cose: Vec<u8>,
    user_handle: Option<String>,
    /// Whether the authenticator checked a PIN or biometric.
    pub user_verified: bool,
}

impl SoftPasskey {
    /// An RS256 passkey. They all share one key pair, but differ in their ID
    /// and PRF secret.
    pub fn new(cred_id: &[u8]) -> Self {
        let n = signer()
            .public_key()
            .modulus()
            .big_endian_without_leading_zero()
            .to_vec();
        // {1: 3 (RSA), 3: -257 (RS256), -1: n, -2: e}
        let mut cose = vec![0xA4, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20];
        cbor_bytes(&mut cose, &n);
        cose.push(0x21);
        cbor_bytes(&mut cose, &[1, 0, 1]);
        Self::with_key(cred_id, cose)
    }

    /// A passkey with any COSE public key: it can register, but not sign.
    pub fn with_key(cred_id: &[u8], cose: Vec<u8>) -> Self {
        Self {
            cred_id: cred_id.to_vec(),
            cose,
            user_handle: None,
            user_verified: true,
        }
    }

    pub fn id(&self) -> String {
        b64(&self.cred_id)
    }

    /// What `prf.results.first` would be for this input (both base64url).
    pub fn prf(&self, salt: &str) -> String {
        b64(hkdf_key(&self.cred_id, &unb64(salt), "soft passkey prf").as_ref())
    }

    fn auth_data(&self, options: &Value, attested: bool) -> Vec<u8> {
        let rp = options["rpId"].as_str().or(options["rp"]["id"].as_str());
        let mut d = Sha256::digest(rp.unwrap().as_bytes()).to_vec();
        // User present, backup eligible and backed up; then user verified,
        // and whether the credential itself follows.
        d.push(0x19 | if self.user_verified { 0x04 } else { 0 } | if attested { 0x40 } else { 0 });
        d.extend_from_slice(&[0; 4]); // synced passkeys don't count
        if attested {
            d.extend_from_slice(&[0; 16]);
            d.extend_from_slice(&(self.cred_id.len() as u16).to_be_bytes());
            d.extend_from_slice(&self.cred_id);
            d.extend_from_slice(&self.cose);
        }
        d
    }

    fn client_data(options: &Value, kind: &str, origin: &str) -> Vec<u8> {
        json!({ "type": kind, "challenge": options["challenge"], "origin": origin,
                "crossOrigin": false })
        .to_string()
        .into_bytes()
    }

    /// Answers `navigator.credentials.create` for the server's `options`.
    pub fn create(&mut self, options: &Value, origin: &str) -> Value {
        let options = &options["publicKey"];
        self.user_handle = options["user"]["id"].as_str().map(str::to_string);
        // {"fmt": "none", "attStmt": {}, "authData": ...}
        let mut att = vec![0xA3, 0x63];
        att.extend_from_slice(b"fmt\x64none\x67attStmt\xA0\x68authData");
        cbor_bytes(&mut att, &self.auth_data(options, true));
        json!({
            "id": self.id(), "rawId": self.id(), "type": "public-key", "extensions": {},
            "response": {
                "attestationObject": b64(&att),
                "clientDataJSON": b64(&Self::client_data(options, "webauthn.create", origin)),
            },
        })
    }

    /// Answers `navigator.credentials.get`.
    pub fn get(&self, options: &Value, origin: &str) -> Value {
        let options = &options["publicKey"];
        let data = self.auth_data(options, false);
        let client = Self::client_data(options, "webauthn.get", origin);
        let mut signed = data.clone();
        signed.extend_from_slice(&Sha256::digest(&client));
        // PKCS#1 v1.5 is deterministic: the same data gets the same signature.
        let key = signer();
        let mut sig = vec![0; key.public_modulus_len()];
        key.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), &signed, &mut sig)
            .unwrap();
        json!({
            "id": self.id(), "rawId": self.id(), "type": "public-key", "extensions": {},
            "response": {
                "authenticatorData": b64(&data),
                "clientDataJSON": b64(&client),
                "signature": b64(&sig),
                "userHandle": self.user_handle,
            },
        })
    }
}

fn signer() -> RsaKeyPair {
    let body: String = TEST_RSA_KEY
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(body)
        .unwrap();
    // PKCS#1 (`RSA PRIVATE KEY`).
    RsaKeyPair::from_der(&der).unwrap()
}
