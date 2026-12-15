//! Every check on the ID token, one at a time, without a provider. The whole
//! flow against a mock provider is in `oidc_tests.rs`.

use serde_json::json;

use super::*;
use crate::oidc_tests::{TestKey, b64};

const ISSUER: &str = "https://auth.example.lan";
const CLIENT_ID: &str = "tidemark";
const SECRET: &str = "a client+secret/with: signs, long enough";

fn config() -> OidcConfig {
    OidcConfig {
        issuer: ISSUER.into(),
        client_id: CLIENT_ID.into(),
        client_secret: SECRET.into(),
        scopes: vec!["openid".into(), "email".into()],
        provider_name: "Test".into(),
        ca_file: None,
        auto_register: false,
        allowed_groups: vec![],
    }
}

fn client() -> Client {
    Client::new(
        &config(),
        "http://localhost:8080/api/auth/oidc/callback".into(),
    )
    .unwrap()
}

fn metadata_with(algorithms: &[&str], keys: &[Value], auth_methods: Option<Value>) -> Metadata {
    let mut discovery = json!({
        "issuer": ISSUER,
        "authorization_endpoint": format!("{ISSUER}/authorize"),
        "token_endpoint": format!("{ISSUER}/token"),
        "jwks_uri": format!("{ISSUER}/jwks"),
        "id_token_signing_alg_values_supported": algorithms,
    });
    if let Some(m) = auth_methods {
        discovery["token_endpoint_auth_methods_supported"] = m;
    }
    Metadata {
        discovery: serde_json::from_value(discovery).unwrap(),
        keys: keys
            .iter()
            .map(|k| serde_json::from_value(k.clone()).unwrap())
            .collect(),
    }
}

fn metadata(algorithms: &[&str], keys: &[Value]) -> Metadata {
    metadata_with(algorithms, keys, None)
}

fn now() -> i64 {
    crate::db::now()
}

fn claims() -> Value {
    json!({
        "iss": ISSUER, "sub": "user-1", "aud": CLIENT_ID, "nonce": "n1",
        "iat": now(), "exp": now() + 300,
    })
}

fn is_key_miss(r: Result<Claims, Rejected>) -> bool {
    matches!(r, Err(Rejected::Key(_)))
}

#[test]
fn accepts_each_kind_of_key() {
    let client = client();
    let keys = [TestKey::ed25519(), TestKey::p256(), TestKey::rsa()];
    let jwks: Vec<Value> = keys.iter().map(|k| k.jwk(k.alg())).collect();
    let md = metadata(&["EdDSA", "ES256", "RS256", "ES512"], &jwks);
    for key in &keys {
        let alg = key.alg();
        let mut c = claims();
        c["at_hash"] = json!(key.at_hash("access"));
        let token = key.sign(alg, &c);
        let got = client.verify(&md, &token, "access", "n1").unwrap();
        assert_eq!(got.sub, "user-1", "{alg}");
        assert!(client.verify(&md, &token, "other", "n1").is_err(), "{alg}");
        // Without a key ID, the only key of the right kind is used.
        let token = key.sign_with(&json!({ "alg": alg }), &c);
        assert!(client.verify(&md, &token, "access", "n1").is_ok(), "{alg}");
    }
    // Once the provider stops announcing an algorithm, its tokens aren't accepted.
    let md = metadata(&["RS256"], &jwks);
    let token = keys[0].sign("EdDSA", &claims());
    assert!(client.verify(&md, &token, "", "n1").is_err());
}

#[test]
fn without_an_announcement_only_rs256_is_accepted() {
    let client = client();
    let rsa = TestKey::rsa();
    let ed = TestKey::ed25519();
    let md: Metadata = Metadata {
        discovery: serde_json::from_value(json!({
            "issuer": ISSUER,
            "authorization_endpoint": format!("{ISSUER}/authorize"),
            "token_endpoint": format!("{ISSUER}/token"),
            "jwks_uri": format!("{ISSUER}/jwks"),
        }))
        .unwrap(),
        keys: [rsa.jwk("r"), ed.jwk("e")]
            .iter()
            .map(|k| serde_json::from_value(k.clone()).unwrap())
            .collect(),
    };
    assert!(
        client
            .verify(&md, &rsa.sign("r", &claims()), "", "n1")
            .is_ok()
    );
    assert!(
        client
            .verify(&md, &ed.sign("e", &claims()), "", "n1")
            .is_err()
    );
}

#[test]
fn rejects_bad_tokens() {
    let client = client();
    let key = TestKey::ed25519();
    let md = metadata(&["EdDSA"], &[key.jwk("k1")]);
    let check = |token: &str| client.verify(&md, token, "access", "n1");
    let with = |name: &str, value: Value| {
        let mut c = claims();
        c[name] = value;
        key.sign("k1", &c)
    };
    let without = |name: &str| {
        let mut c = claims();
        c.as_object_mut().unwrap().remove(name);
        key.sign("k1", &c)
    };
    let header = |extra: Value| {
        let mut h = json!({ "alg": "EdDSA", "kid": "k1" });
        h.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        key.sign_with(&h, &claims())
    };
    assert!(check(&key.sign("k1", &claims())).is_ok());
    assert!(check(&with("aud", json!([CLIENT_ID]))).is_ok());
    assert!(check(&header(json!({ "typ": "jwt" }))).is_ok());
    assert!(check(&with("nbf", json!(now() - 5))).is_ok());
    assert!(
        check(&with("iat", json!(now() + 60))).is_ok(),
        "a little skew"
    );
    let cases = [
        ("wrong nonce", with("nonce", json!("n2"))),
        ("no nonce", without("nonce")),
        ("wrong issuer", with("iss", json!("https://evil.example"))),
        ("no issuer", without("iss")),
        ("wrong audience", with("aud", json!("other"))),
        (
            "another audience too",
            with("aud", json!([CLIENT_ID, "other"])),
        ),
        ("empty audience", with("aud", json!([]))),
        ("no audience", without("aud")),
        ("expired", with("exp", json!(now() - 5))),
        ("no expiry", without("exp")),
        ("not yet valid", with("nbf", json!(now() + 60))),
        ("issued in the future", with("iat", json!(now() + 3600))),
        ("no issue time", without("iat")),
        ("empty subject", with("sub", json!(""))),
        ("no subject", without("sub")),
        ("wrong at_hash", with("at_hash", json!("AAAA"))),
        ("unknown key", key.sign("k2", &claims())),
        ("another key", TestKey::ed25519().sign("k1", &claims())),
        ("another type", header(json!({ "typ": "at+jwt" }))),
        ("nested", header(json!({ "cty": "JWT" }))),
        ("critical header", header(json!({ "crit": ["x"], "x": 1 }))),
        ("garbage", "not.a.jwt".into()),
    ];
    for (name, token) in cases {
        assert!(check(&token).is_err(), "{name}");
    }

    // A changed payload no longer matches the signature.
    let token = key.sign("k1", &claims());
    let parts: Vec<&str> = token.split('.').collect();
    let mut c = claims();
    c["sub"] = json!("admin");
    let forged = format!("{}.{}.{}", parts[0], b64(c.to_string()), parts[2]);
    assert!(check(&forged).is_err());
    let unsigned = format!("{}.{}.", b64(r#"{"alg":"none"}"#), parts[1]);
    assert!(check(&unsigned).is_err());

    // Two keys that could have signed it: not a guess, a refusal.
    let md = metadata(&["EdDSA"], &[key.jwk("k1"), TestKey::ed25519().jwk("k1")]);
    assert!(client.verify(&md, &token, "access", "n1").is_err());
    // A key meant for encryption isn't used.
    let mut jwk = key.jwk("k1");
    jwk["use"] = json!("enc");
    let md = metadata(&["EdDSA"], &[jwk]);
    assert!(client.verify(&md, &token, "access", "n1").is_err());
    // A key published for another algorithm isn't used for this one.
    let mut jwk = key.jwk("k1");
    jwk["alg"] = json!("ES256");
    let md = metadata(&["EdDSA"], &[jwk]);
    assert!(client.verify(&md, &token, "access", "n1").is_err());
}

/// What makes the client fetch the provider's keys again: only a token that
/// none of the known keys verifies.
#[test]
fn only_key_misses_ask_for_new_keys() {
    let client = client();
    let key = TestKey::ed25519();
    let md = metadata(&["EdDSA"], &[key.jwk("k1")]);
    assert!(is_key_miss(client.verify(
        &md,
        &key.sign("k2", &claims()),
        "",
        "n1"
    )));
    assert!(is_key_miss(client.verify(
        &md,
        &TestKey::ed25519().sign("k1", &claims()),
        "",
        "n1"
    )));
    let mut c = claims();
    c["nonce"] = json!("n2");
    let r = client.verify(&md, &key.sign("k1", &c), "", "n1");
    assert!(matches!(r, Err(Rejected::Other(_))));
}

#[test]
fn shared_secrets_are_only_the_client_secret() {
    let client = client();
    let hs256 = |secret: &[u8]| {
        jsonwebtoken::encode(
            &jsonwebtoken::Header::new(Algorithm::HS256),
            &claims(),
            &jsonwebtoken::EncodingKey::from_secret(secret).unwrap(),
        )
        .unwrap()
    };
    let key = TestKey::ed25519();
    let public = key.jwk("k1");
    let token = hs256(SECRET.as_bytes());
    let md = metadata(&["HS256"], &[]);
    assert!(client.verify(&md, &token, "", "n1").is_ok());
    assert!(client.verify(&md, &hs256(b"wrong"), "", "n1").is_err());
    let md = metadata(&["EdDSA"], std::slice::from_ref(&public));
    assert!(
        client.verify(&md, &token, "", "n1").is_err(),
        "not announced"
    );
    // Signed with the public key as the secret, which anyone could do.
    let md = metadata(&["EdDSA", "HS256"], std::slice::from_ref(&public));
    let x = URL_SAFE_NO_PAD
        .decode(public["x"].as_str().unwrap())
        .unwrap();
    assert!(client.verify(&md, &hs256(&x), "", "n1").is_err());
}

#[test]
fn encodes_the_client_credentials() {
    let encoded = client().basic_auth();
    let decoded = STANDARD
        .decode(encoded.strip_prefix("Basic ").unwrap())
        .unwrap();
    assert_eq!(
        String::from_utf8(decoded).unwrap(),
        "tidemark:a+client%2Bsecret%2Fwith%3A+signs%2C+long+enough"
    );
}

#[test]
fn client_secret_post_only_when_basic_isnt_offered() {
    let client = client();
    let md = |m: Option<Value>| metadata_with(&["EdDSA"], &[], m);
    assert!(!client.secret_in_body(&md(None).discovery));
    assert!(!client.secret_in_body(&md(Some(json!(["client_secret_basic"]))).discovery));
    assert!(
        !client.secret_in_body(
            &md(Some(json!(["client_secret_post", "client_secret_basic"]))).discovery
        )
    );
    assert!(client.secret_in_body(&md(Some(json!(["client_secret_post"]))).discovery));
    assert!(!client.secret_in_body(&md(Some(json!(["private_key_jwt"]))).discovery));
}

#[test]
fn groups_claim_parsing() {
    let groups = |v: Value| {
        let mut c = claims();
        c["groups"] = v;
        serde_json::from_value::<Claims>(c).unwrap().groups()
    };
    assert_eq!(groups(json!(["a", "b"])), ["a", "b"]);
    assert_eq!(groups(json!("a")), ["a"]);
    assert_eq!(groups(json!(["a", 1, null])), ["a"]);
    assert!(groups(json!({ "a": 1 })).is_empty());
    assert!(groups(Value::Null).is_empty());
}

#[tokio::test]
async fn authorization_url_carries_pkce_state_and_nonce() {
    // Discovery isn't reachable here; build the URL from known metadata.
    let client = client();
    *client.metadata.lock().await = Some((Instant::now(), Arc::new(metadata(&["EdDSA"], &[]))));
    let url: Url = client
        .authorize_url("st", "no", "verifier")
        .await
        .unwrap()
        .parse()
        .unwrap();
    assert!(url.as_str().starts_with(&format!("{ISSUER}/authorize?")));
    let q: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["client_id"], CLIENT_ID);
    assert_eq!(q["state"], "st");
    assert_eq!(q["nonce"], "no");
    // `openid` once, first.
    assert_eq!(q["scope"], "openid email");
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["code_challenge"], b64(Sha256::digest(b"verifier")));
    assert!(!url.as_str().contains("verifier"));
}
