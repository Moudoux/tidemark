//! Data sealed and derived by the version before the dependency updates of
//! December 2026. Every later version must open and reproduce it, or existing
//! diaries and unlockers are lost. Never edit these constants to make a test
//! pass: a failure here means the change breaks real data.
//!
//! All keys, passphrases and codes are made up.

use base64::Engine;
use webauthn_rs::prelude::{Passkey, PublicKeyCredential, Url, WebauthnBuilder};

use crate::{
    crypto::{Cipher, KdfParams, argon2id, decode_recovery_code, encode_recovery_code, hkdf_key},
    soft_passkey::SoftPasskey,
};

pub(crate) const SERVER_KEY: [u8; 32] = [0x11; 32];
pub(crate) const DEK: [u8; 32] = [0x22; 32];
pub(crate) const USER: &str = "fixture-user";

pub(crate) const PRF_OUTPUT: [u8; 32] = [0x66; 32];
pub(crate) const PRF_SALT: [u8; 32] = [0x77; 32];
pub(crate) const PASSPHRASE: &str = "fixture passphrase, not real";
pub(crate) const PASSPHRASE_SALT: [u8; 16] = [0x55; 16];
/// The production Argon2id parameters, as stored with an unlocker.
pub(crate) const PASSPHRASE_PARAMS: &str = "m=65536,t=3,p=1";
pub(crate) const RECOVERY_SALT: [u8; 16] = [0x88; 16];
pub(crate) const RECOVERY_CODE: &str = "0M91-YB1S-8S9P-0VBT-GYAA-3BNV-S3AY-5VZW";
const RECOVERY_BYTES: &str = "05121f2c394653606d7a8794a1aebbc8d5e2effc";

/// `DEK` wrapped for `dek:v1:fixture-user:fixture-<kind>`, with one layer
/// (the key-encryption key), as stored before the server-key layer existed.
pub(crate) const WRAPPED_PRF: &str = "AZp98oEvqoZm/uXTTXly1ghYq93ai3XxgbM29DQmpp60mJ53agbUVK22WrelZPjbQb7gdR4hn2a4TUFpUCgCM7/tCwr/KPq1Pw==";
pub(crate) const WRAPPED_PASSPHRASE: &str = "Ab2m02VLA8xQWK7YlT+zWt0glMQkTn0JkvfaiUa/qpskSPsYaXOFyZ5r0j76yqyUS12THLOST99TuMsSj3qfRJBzx2VAQKqJoQ==";
pub(crate) const WRAPPED_RECOVERY: &str = "AcPXX6DT+voUhrsFBH7Q5tcjkcHumNr/asCIqY/h5sOwE2Q3UDvkjJYOz0/pVtAetz8uPjPylp9ynj/4d6Dnn6WkfqWWWtjJGw==";

/// `{"mood":4,"journal":"fixture"}` under `DEK`.
const ENTRY: &str = "AcdyXN+R7NbuBqZMFq4lRGqGH+86megWDb4/j2ysSrE0faOkzvlv8Fk5Vys5fz65Am8xDuhOx53v1SUyzIrs8J5LgAG8Odo=";
/// The server key's canary (`meta.key_check`).
pub(crate) const KEY_CHECK: &str =
    "AUzcLeAZuWjLLJCod2hhZWD51kVsG/k/yE+9fULs19uxB6bWyoHUJuOKhkwQyX6tEm+7WjhGM1INgDcW+e0=";

/// Serialized passkeys (webauthn-rs 0.6.2), and the same sealed by the server key.
const PASSKEY_ES256: &str = r#"{"cred":{"cred_id":"Zml4dHVyZS1lczI1Ni1pZA","cred":{"type_":"ES256","key":{"EC_EC2":{"curve":"SECP256R1","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"}}},"counter":0,"transports":null,"user_verified":true,"backup_eligible":true,"backup_state":true,"registration_policy":"required","extensions":{"cred_protect":"Ignored","hmac_create_secret":"NotRequested","appid":"NotRequested","cred_props":"Ignored"},"attestation":{"data":"None","metadata":"None"},"attestation_format":"none"}}"#;
const SEALED_ES256: &str = "AZWF8ERiD9YlAbNCkHOKiP6E1vWOid4kft1HHa9GUxFY2fVc+f01kG25Qz/DVUbC6PF5/4b4zwE83WTNcZBrj35aCSGFlmYuyDb7QCm3/W0qpkEZKBxQGXJEJCzvhPyoIVHhxQ5PNtGEtyM7GgIaNGdqd85wIOnCpGq1HwTHbKFUSgsFGjumqdS2EY/DbAlvO8WTZ5tNuBeN7awOF0gqjcJM0Btem+zJr+HuehZIQQneNHZJFjwZriblqW0tVb3m6ucIiVhAofXBEwuzGwKplKgTD3YUahNzB2r06UNMlnlAolFkrpe/q1tHpQdA7I/sO7hW7aUe57BL/4yv964JzCTs0MzjG2uCGv2eaRaoPJgfSJxY7oZngO8zrPWROR1/+j/9ae71W8Ku1wsbP3/cuqhArvBwR/8PEYumsQB4jdnMtQY6kIDRfsCX5+4oLrZmW0ibxo/7NlR0B3NKt7XkYwZJrDD4pFmt5lwTBk8mfOmXGd/43sajbEOgVLjeyBFBLp1w3uYWQLSKwXMB7qk6/N7p3HdSVamYYn3bTHBkhlQTzhzzDZ3EqFfmSaMrwr8zUxpv+ObayhsLsmYvQ+tK0b5hLpnJ1pmvM71hO1jTYoZKs9LITWPnVa22XfOUCG9oNAskzNh8hUCLtMUnOJNax5kDvg9E33GnOy60ZA+aFpp07qRzBVPIiYGvd7DrdWY8LCpUCy8F9Vtce76ldbaHqCG7wrNScjrWDzGz+SK1gEWG7orq6SnUsDG33gDwRfw=";
const PASSKEY_RS256: &str = r#"{"cred":{"cred_id":"Zml4dHVyZS1yczI1Ni1pZA","cred":{"type_":"RS256","key":{"RSA":{"n":"whXyxdH7xFKLekmf7fG6EgCtnJ3FCz6bPFMJ4yGqFLe_iw7NIt_jUVtmo9rz1ce5Hu8Q4C0_TOn1lm8jYj3q9sMOMT0tooSxq0NEA8h7_6FxCH-7sno8SW54MaxcKOcxcVYNKv5jbHRBa7ipKQW3rrbkzMMpuPj__OuvhBRsFnvFi2jh91PShflyWTP2ZdKW0IKJGxivkRgk82_6QeQpC07D-wVHHq8Q4GwZb-cz5pykkfoM9_wmx1pNsOgLk3kVttzSUWBjpoQRTrERwwTxh7KHX6zQqMWdpQ0EznoiKbgi_Vzmfx2wIrPHkUPRbLIF4IHcouoHkH2BKJrqNAINHQ","e":[1,0,1]}}},"counter":0,"transports":null,"user_verified":true,"backup_eligible":true,"backup_state":true,"registration_policy":"required","extensions":{"cred_protect":"Ignored","hmac_create_secret":"NotRequested","appid":"NotRequested","cred_props":"Ignored"},"attestation":{"data":"None","metadata":"None"},"attestation_format":"none"}}"#;
pub(crate) const SEALED_RS256: &str = "AePPZRLS6drTnQWcbaREBfXfe/kDxnhGN679RmzyFu9Ex5l6g/ESt9GXoXjoszPDo+C9w6nUpregp+1NmeWpQQYRKUBhZSGeAPEevzujdyfwft4Ev5a2BnZGSIiqZo0866OzEBfFcChWMmH6feHYi/pdX4UoKKbJLhwqaSHei9zcGv2M3ab+/Fp8hEWoryKxPRv17NjJkVbVcyF6gusftKVmYI0VyWlxhT51ZgMly+BkhQBb8zXP533KfNLIAHlFtxTUS/R9jB7RNDBcgd5i7iVHj9P5YyUauGni1A99Lj5gvYYdRKro2jbKuxGjoXk/ffIlaqtmSmiFMtYg7k9Aq56ezUE3PdsTMgry9F3d5AmyfqM1Kl103kLWcjisQ6ze18fnyCCW4YoUQ6AGd5bLfITuhzq1U6ZURe43+XW8N3qlkQJ6L7gOlvuSfYijjpkfalndlm27wijZP3yRj/DDsRSMD9U5nFZuPtG+tWsxW5iNh61XWK9IsNaVloO4v0WmKnnYXLYDw4J+oxsf+ZsjhuuIZEz/SR7gx7qrTwcfCti46ViQWpmNJC1IAsg9xfFRGfb44bsAS+Jjx/elL6bKMACwGAJuGE4Bn+4cOjDTlWOaHI2q8eC3g3ERS+aRfQ8zOJzhoixc02/ZBShIPwwg9OyiOLguLZIwClToXCeuRyzyDtcjl67ipZOsrRNzlYHsNqRu6IPNjVYPSnyTUKFHmzrZ7WZhtaU9YFtr6NQ62+kdTHpAafojZ3lEgqr+izazpXZvso6MY/1jugsqv6CSgAeInvC9c6qxYMDS4mk5PXHaBZ4XC0e5MVeYyo6JSSXdD3yRKuUOWeVmXfJfj8cMHbtxfL7vSWBO5jH29GR4nw1Ia7GT4YE8LWqAmqXGmK+ofHUumt0uQgCeFbo0z4RSbCV4aHPj1+A1cczCirA+QSiqtEFIP3ItcWcsK6XKRLtaWanagILmTtOxHR8LQcmcxbL1OQnZeWvVx4plLZ0b2a+yWgSwjvWt1bLyGbWSNga485L+kvCmP7Sb1sb2uoBqepNwlZuDBwOsc2FW+xrk0AIi4ErTv6aQG+aSEnh0";

pub(crate) fn b64(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD.decode(s).unwrap()
}

fn b64url(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

#[test]
fn sealed_data_still_opens() {
    let user = Cipher::from_key(&DEK).unwrap();
    let plain = user
        .decrypt("entry:fixture-user:2026-01-02", &b64(ENTRY))
        .unwrap();
    assert_eq!(&plain[..], br#"{"mood":4,"journal":"fixture"}"#);
    assert!(
        user.decrypt("entry:fixture-user:2026-01-03", &b64(ENTRY))
            .is_err()
    );
    let server = Cipher::from_key(&SERVER_KEY).unwrap();
    let plain = server.decrypt("meta:key_check", &b64(KEY_CHECK)).unwrap();
    assert_eq!(&plain[..], b"tidemark-key-check-v1");
}

#[test]
fn hkdf_output_is_unchanged() {
    for (info, expected) in [
        (
            "tidemark/kek/v1/prf",
            "04446fe7db334f26ad21b51f175c60b9ac225fda9d3441ada0743705bd2ef3b1",
        ),
        (
            "tidemark/kek/v1/passphrase",
            "f1fb894f6020424de08969e77b346b6ae5ad680c18ee7999621c3c4e4a230376",
        ),
        (
            "tidemark/kek/v1/recovery",
            "010295530a062f753183f6ee160abb49fc03b2761b589b73f7f6411e22d26cd0",
        ),
    ] {
        assert_eq!(
            hex::encode(*hkdf_key(&[0x33; 32], &[0x44; 32], info)),
            expected
        );
    }
}

#[test]
fn argon2id_output_is_unchanged() {
    let hash =
        |params| hex::encode(*argon2id(PASSPHRASE.as_bytes(), &PASSPHRASE_SALT, params).unwrap());
    let production = KdfParams {
        m_kib: 65536,
        t: 3,
        p: 1,
    };
    assert_eq!(production.encode(), PASSPHRASE_PARAMS);
    assert_eq!(KdfParams::decode(PASSPHRASE_PARAMS).unwrap(), production);
    assert_eq!(
        hash(production),
        "5494a8890bae7f81f3b2fd92e3cf257a3b487da5be6d0c55c7be5e4039f33545"
    );
    let other = KdfParams {
        m_kib: 256,
        t: 2,
        p: 2,
    };
    assert_eq!(
        hash(other),
        "ad5021c3e5823b1619a3ec0a017562b68cf528d46f003eeb7574fa348487967e"
    );
}

#[test]
fn recovery_codes_are_unchanged() {
    let bytes: [u8; 20] = hex::decode(RECOVERY_BYTES).unwrap().try_into().unwrap();
    assert_eq!(&encode_recovery_code(&bytes)[..], RECOVERY_CODE);
    assert_eq!(*decode_recovery_code(RECOVERY_CODE).unwrap(), bytes);
}

#[test]
fn every_unlocker_kind_still_opens_the_data_key() {
    let stretched = argon2id(
        PASSPHRASE.as_bytes(),
        &PASSPHRASE_SALT,
        KdfParams::decode(PASSPHRASE_PARAMS).unwrap(),
    )
    .unwrap();
    let code = decode_recovery_code(RECOVERY_CODE).unwrap();
    for (kind, kek, wrapped) in [
        (
            "prf",
            hkdf_key(&PRF_OUTPUT, &PRF_SALT, "tidemark/kek/v1/prf"),
            WRAPPED_PRF,
        ),
        (
            "passphrase",
            hkdf_key(&*stretched, &PASSPHRASE_SALT, "tidemark/kek/v1/passphrase"),
            WRAPPED_PASSPHRASE,
        ),
        (
            "recovery",
            hkdf_key(&*code, &RECOVERY_SALT, "tidemark/kek/v1/recovery"),
            WRAPPED_RECOVERY,
        ),
    ] {
        let dek = Cipher::from_key(&*kek)
            .unwrap()
            .decrypt(&format!("dek:v1:{USER}:fixture-{kind}"), &b64(wrapped))
            .unwrap();
        assert_eq!(&dek[..], DEK, "{kind}");
    }
}

#[test]
fn stored_passkeys_still_load_and_verify() {
    let server = Cipher::from_key(&SERVER_KEY).unwrap();
    let origin = Url::parse("http://localhost:8080").unwrap();
    let webauthn = WebauthnBuilder::new("localhost", &origin)
        .unwrap()
        .build()
        .unwrap();
    for (id, plain, sealed) in [
        ("fixture-es256-id", PASSKEY_ES256, SEALED_ES256),
        ("fixture-rs256-id", PASSKEY_RS256, SEALED_RS256),
    ] {
        let soft = SoftPasskey::new(id.as_bytes());
        let from_json: Passkey = serde_json::from_str(plain).unwrap();
        let stored: Passkey = server
            .decrypt_json(&format!("passkey:{}", soft.id()), &b64(sealed))
            .unwrap();
        assert_eq!(stored, from_json);
        assert_eq!(soft.id(), b64url(stored.cred_id()));
        assert_eq!(stored.get_public_key(), from_json.get_public_key());

        // The software passkey can only sign for the RS256 one.
        let (options, state) = webauthn.start_passkey_authentication(&[stored]).unwrap();
        let answer = soft.get(
            &serde_json::to_value(&options).unwrap(),
            "http://localhost:8080",
        );
        let answer: PublicKeyCredential = serde_json::from_value(answer).unwrap();
        let result = webauthn.finish_passkey_authentication(&answer, &state);
        if id == "fixture-rs256-id" {
            assert!(result.unwrap().user_verified());
        } else {
            assert!(result.is_err());
        }
    }
}

/// What chrono 0.4.45 made of these inputs, before Tidemark moved off it:
/// `NaiveDate::parse_from_str(s, "%Y-%m-%d")` (every day from a client), then
/// `NaiveDate::from_str` (days read back from the database), each followed by
/// `to_string()`, which is what's stored and bound into each entry's sealing.
const CHRONO_DAYS: &[(&str, Option<&str>, Option<&str>)] = &[
    ("2026-12-15", Some("2026-12-15"), Some("2026-12-15")),
    ("2026-1-5", Some("2026-01-05"), Some("2026-01-05")),
    (" 2026-01-05", Some("2026-01-05"), Some("2026-01-05")),
    ("2026- 01-05", Some("2026-01-05"), Some("2026-01-05")),
    ("2026 -01-05", None, Some("2026-01-05")),
    ("2026-01-05 ", None, Some("2026-01-05")),
    ("\t2026-01-05", Some("2026-01-05"), Some("2026-01-05")),
    ("+2026-01-05", Some("2026-01-05"), Some("2026-01-05")),
    ("-0001-01-01", Some("-0001-01-01"), Some("-0001-01-01")),
    ("-1-01-01", Some("-0001-01-01"), Some("-0001-01-01")),
    ("0000-02-29", Some("0000-02-29"), Some("0000-02-29")),
    ("0001-01-01", Some("0001-01-01"), Some("0001-01-01")),
    ("10000-01-01", None, None),
    ("+10000-01-01", Some("+10000-01-01"), Some("+10000-01-01")),
    ("+012345-06-07", Some("+12345-06-07"), Some("+12345-06-07")),
    ("2026-02-29", None, None),
    ("2024-02-29", Some("2024-02-29"), Some("2024-02-29")),
    ("26-01-05", Some("0026-01-05"), Some("0026-01-05")),
    ("2026-001-05", None, None),
    ("2026-13-01", None, None),
    ("2026-00-10", None, None),
    ("2026-01-00", None, None),
    ("2026-01-32", None, None),
    ("", None, None),
    (
        "+262142-12-31",
        Some("+262142-12-31"),
        Some("+262142-12-31"),
    ),
    ("+262143-01-01", None, None),
    (
        "-262143-01-01",
        Some("-262143-01-01"),
        Some("-262143-01-01"),
    ),
    ("-262144-12-31", None, None),
    ("2026-01-05T00", None, None),
    ("2026-1-05x", None, None),
    ("2026--1-05", None, None),
    ("2026-+1-05", None, None),
    ("+-2026-01-05", None, None),
    ("2026-01-5", Some("2026-01-05"), Some("2026-01-05")),
    ("2026/01/05", None, None),
    ("\u{3000}2026-01-05", Some("2026-01-05"), Some("2026-01-05")),
    ("2026-\u{a0}01-05", Some("2026-01-05"), Some("2026-01-05")),
    ("99999-01-01", None, None),
    ("+99999999999999999999-01-01", None, None),
    ("1900-01-01", Some("1900-01-01"), Some("1900-01-01")),
    ("9999-12-31", Some("9999-12-31"), Some("9999-12-31")),
];

#[test]
fn days_read_and_write_as_chrono_did() {
    use crate::day::Day;
    for &(input, strict, lenient) in CHRONO_DAYS {
        let got = Day::parse(input).map(|d| d.to_string());
        assert_eq!(got.as_deref(), strict, "parse {input:?}");
        let got = input.parse::<Day>().ok().map(|d| d.to_string());
        assert_eq!(got.as_deref(), lenient, "from_str {input:?}");
    }
    // `%A` and `num_days_from_monday`, from 2026-12-14 (a Monday).
    let monday = Day::from_ymd(2026, 12, 14).unwrap();
    for (i, name) in [
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
        "Sunday",
    ]
    .into_iter()
    .enumerate()
    {
        let d = monday.plus_days(i as i64);
        assert_eq!(d.weekday_name(), name);
        assert_eq!(usize::from(d.weekday_from_monday()), i);
    }
    let d = Day::parse("2024-02-28").unwrap();
    assert_eq!(d.plus_days(1).to_string(), "2024-02-29");
    assert_eq!(d.plus_days(2).to_string(), "2024-03-01");
    assert_eq!(d.minus_days(365).to_string(), "2023-02-28");
    assert_eq!(d.plus_days(2).minus_days(366).to_string(), "2023-03-01");
    assert_eq!(d.plus_days(2).days_since(d), 2);
    assert_eq!(d.days_since(d.plus_days(2)), -2);
}

#[test]
fn export_timestamps_are_written_as_chrono_did() {
    use crate::day::rfc3339_at;
    // chrono's `Utc.timestamp_opt(secs, nanos).to_rfc3339()`.
    for (nanos, expected) in [
        (0, "2026-12-11T14:40:00+00:00"),
        (123_000_000, "2026-12-11T14:40:00.123+00:00"),
        (123_456_000, "2026-12-11T14:40:00.123456+00:00"),
        (123_456_789, "2026-12-11T14:40:00.123456789+00:00"),
        (100, "2026-12-11T14:40:00.000000100+00:00"),
        (1_000_000, "2026-12-11T14:40:00.001+00:00"),
    ] {
        assert_eq!(rfc3339_at(1_797_000_000, nanos), expected);
    }
}
