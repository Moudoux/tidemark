//! `GET /api/attention` against the mock OpenID provider of `oidc_tests.rs`,
//! with access tokens signed by its locally generated key.

use std::sync::Arc;

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    config::AttentionConfig,
    db::{self, NewIdentity},
    oidc_tests::{
        CLIENT_ID, CLIENT_SECRET, Harness, Reply, TestKey, b64, harness, harness_custom, rw_key,
    },
};

const AUDIENCE: &str = "https://devops.lan/attention";
const SITE: &str = "https://devops.lan";
const PATH: &str = "/api/attention";

fn with_attention(mut h: Harness) -> Harness {
    let mut cfg = (*h.state.config).clone();
    cfg.attention = Some(AttentionConfig {
        audience: AUDIENCE.into(),
        origin: SITE.into(),
    });
    h.state.config = Arc::new(cfg);
    h
}

async fn setup() -> Harness {
    with_attention(harness().await)
}

/// The claims Pocket ID puts in an access token for the landing page.
fn claims(h: &Harness, sub: &str) -> Value {
    let now = db::now();
    json!({
        "iss": h.mock.issuer, "sub": sub, "aud": [AUDIENCE],
        "iat": now, "nbf": now, "exp": now + 300,
        "scope": "attention.read", "scp": ["attention.read"],
        "client_id": "devops.lan", "jti": "j1",
    })
}

fn header(h: &Harness) -> Value {
    let st = h.mock.st();
    json!({ "alg": st.key.alg(), "kid": st.kid, "typ": "at+jwt" })
}

fn sign(h: &Harness, header: &Value, claims: &Value) -> String {
    h.mock.st().key.sign_with(header, claims)
}

fn token(h: &Harness, sub: &str) -> String {
    sign(h, &header(h), &claims(h, sub))
}

async fn ask(
    h: &Harness,
    token: Option<&str>,
    origin: Option<&str>,
    cookie: Option<&str>,
) -> Reply {
    let mut req = Request::get(PATH);
    if let Some(t) = token {
        req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    if let Some(o) = origin {
        req = req.header(header::ORIGIN, o);
    }
    if let Some(c) = cookie {
        req = req.header(header::COOKIE, c);
    }
    h.send(req.body(Body::empty()).unwrap()).await
}

async fn get_with_bearer(h: &Harness, path: &str, bearer: &str) -> Reply {
    h.send(
        Request::get(path)
            .header(header::AUTHORIZATION, bearer)
            .body(Body::empty())
            .unwrap(),
    )
    .await
}

async fn actions(h: &Harness, sub: &str) -> Value {
    let r = ask(h, Some(&token(h, sub)), Some(SITE), None).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    r.body["actions"].clone()
}

fn locked() -> Value {
    json!([{
        "id": "vault_locked",
        "title": "Unlock your diary",
        "detail": "Entries can't be read or saved until you do",
        "path": "/",
    }])
}

/// A user whose identity `sub` at the mock provider is linked; returns
/// (user ID, session cookie).
async fn linked_user(h: &Harness, name: &str, sub: &str) -> (String, String) {
    let user = h.make_user(name).await;
    h.state
        .db
        .insert_oidc_identity(
            &user,
            &NewIdentity {
                id: &uuid::Uuid::new_v4().to_string(),
                issuer: &h.mock.issuer,
                subject: sub,
                label: vec![],
            },
        )
        .await
        .unwrap();
    let session = h.session_for(&user).await;
    (user, session)
}

async fn lock(h: &Harness, session: &str) {
    let r = h.post("/api/vault/lock", json!({}), Some(session)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
}

fn header_of(r: &Reply, name: header::HeaderName) -> Option<&str> {
    r.headers.get(name).and_then(|v| v.to_str().ok())
}

// ---------------------------------------------------------------------------
// Answers
// ---------------------------------------------------------------------------

#[tokio::test]
async fn each_vault_state_and_an_unknown_user() {
    let h = setup().await;
    let (_, session) = linked_user(&h, "alice", "sub-alice").await;
    // No vault yet (setup).
    assert_eq!(actions(&h, "sub-alice").await, json!([]));
    h.setup_vault(&session).await;
    assert_eq!(actions(&h, "sub-alice").await, json!([]), "unlocked");
    lock(&h, &session).await;
    assert_eq!(actions(&h, "sub-alice").await, locked());
    // Nobody linked this identity: no banner, and nobody is created.
    let users = h.state.db.count_users().await.unwrap();
    assert_eq!(actions(&h, "sub-stranger").await, json!([]));
    assert_eq!(h.state.db.count_users().await.unwrap(), users);
}

#[tokio::test]
async fn users_only_see_their_own_state() {
    let h = setup().await;
    let (_, a) = linked_user(&h, "alice", "sub-alice").await;
    let (_, b) = linked_user(&h, "bob", "sub-bob").await;
    h.setup_vault(&a).await;
    h.setup_vault(&b).await;
    lock(&h, &a).await;
    assert_eq!(actions(&h, "sub-alice").await, locked());
    assert_eq!(actions(&h, "sub-bob").await, json!([]));
    lock(&h, &b).await;
    assert_eq!(actions(&h, "sub-bob").await, locked());
}

#[tokio::test]
async fn an_identity_from_another_issuer_is_not_matched() {
    let h = setup().await;
    let user = h.make_user("alice").await;
    h.state
        .db
        .insert_oidc_identity(
            &user,
            &NewIdentity {
                id: "i1",
                issuer: "https://other-issuer.test",
                subject: "sub-alice",
                label: vec![],
            },
        )
        .await
        .unwrap();
    let session = h.session_for(&user).await;
    h.setup_vault(&session).await;
    lock(&h, &session).await;
    assert_eq!(actions(&h, "sub-alice").await, json!([]));
}

#[tokio::test]
async fn asking_changes_nothing() {
    let h = setup().await;
    let (user, session) = linked_user(&h, "alice", "sub-alice").await;
    h.setup_vault(&session).await;
    lock(&h, &session).await;
    let before = h.state.db.list_oidc_identities(&user).await.unwrap();
    for _ in 0..3 {
        assert_eq!(actions(&h, "sub-alice").await, locked());
    }
    let after = h.state.db.list_oidc_identities(&user).await.unwrap();
    assert_eq!(before.len(), after.len());
    assert_eq!(before[0].last_used_at, after[0].last_used_at);
    assert!(h.state.keyring.get(&user).is_none());
}

// ---------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------

/// Every refusal is the same 401, which doesn't say which check failed.
async fn refused(h: &Harness, token: &str, case: &str) {
    let r = ask(h, Some(token), Some(SITE), None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{case}: {:?}", r.body);
    assert_eq!(
        r.body,
        json!({ "error": "authentication required" }),
        "{case}"
    );
    assert_eq!(
        header_of(&r, header::ACCESS_CONTROL_ALLOW_ORIGIN),
        Some(SITE),
        "{case}"
    );
}

#[tokio::test]
async fn bad_tokens_are_refused() {
    let h = setup().await;
    let (_, session) = linked_user(&h, "alice", "sub-alice").await;
    h.setup_vault(&session).await;
    lock(&h, &session).await;
    assert_eq!(actions(&h, "sub-alice").await, locked());

    let now = db::now();
    let changed = |claim: &str, value: Value| {
        let mut c = claims(&h, "sub-alice");
        if value.is_null() {
            c.as_object_mut().unwrap().remove(claim);
        } else {
            c[claim] = value;
        }
        c
    };
    let without_scopes = || {
        let mut c = claims(&h, "sub-alice");
        let o = c.as_object_mut().unwrap();
        o.remove("scope");
        o.remove("scp");
        c
    };
    let with_scopes = |scope: &str, scp: Value| {
        let mut c = claims(&h, "sub-alice");
        c["scope"] = json!(scope);
        c["scp"] = scp;
        c
    };
    let cases = [
        ("wrong issuer", changed("iss", json!("https://evil.test"))),
        ("no issuer", changed("iss", Value::Null)),
        (
            "wrong audience",
            changed("aud", json!("https://other.lan/api")),
        ),
        ("extra audience", changed("aud", json!([AUDIENCE, "other"]))),
        ("the client as audience", changed("aud", json!(CLIENT_ID))),
        (
            "audience twice",
            changed("aud", json!([AUDIENCE, AUDIENCE])),
        ),
        ("empty audience list", changed("aud", json!([]))),
        ("no audience", changed("aud", Value::Null)),
        ("expired", changed("exp", json!(now - 1))),
        ("no exp", changed("exp", Value::Null)),
        ("not valid yet", changed("nbf", json!(now + 3600))),
        ("no sub", changed("sub", Value::Null)),
        ("empty sub", changed("sub", json!(""))),
        ("no scope", without_scopes()),
        (
            "another scope",
            with_scopes("attention.write openid", json!(["attention.write"])),
        ),
        (
            "a scope that only starts the same",
            with_scopes("attention.readers", json!(["attention.read.all"])),
        ),
    ];
    for (case, c) in &cases {
        refused(&h, &sign(&h, &header(&h), c), case).await;
    }

    // The type: an ID token (its claims, or the access token's), a plain JWT, none.
    let id_claims = json!({
        "iss": h.mock.issuer, "sub": "sub-alice", "aud": CLIENT_ID, "nonce": "n",
        "iat": now, "exp": now + 300,
    });
    let alg = h.mock.st().key.alg();
    let kid = h.mock.st().kid.clone();
    for typ in ["JWT", "application/jwt", "id_token+jwt"] {
        let hd = json!({ "alg": alg, "kid": kid, "typ": typ });
        refused(&h, &sign(&h, &hd, &claims(&h, "sub-alice")), typ).await;
        refused(&h, &sign(&h, &hd, &id_claims), typ).await;
    }
    let no_typ = json!({ "alg": alg, "kid": kid });
    refused(&h, &sign(&h, &no_typ, &claims(&h, "sub-alice")), "no typ").await;
    refused(&h, &sign(&h, &header(&h), &id_claims), "ID token claims").await;
    let mut cty = header(&h);
    cty["cty"] = json!("JWT");
    refused(&h, &sign(&h, &cty, &claims(&h, "sub-alice")), "cty").await;

    // The signature: another key under the provider's key ID, none at all,
    // `alg: none`, and a shared secret (the client secret).
    let forged = TestKey::ed25519().sign_with(&header(&h), &claims(&h, "sub-alice"));
    refused(&h, &forged, "wrong signature").await;
    let good = token(&h, "sub-alice");
    let unsigned = format!("{}.", good.rsplit_once('.').unwrap().0);
    refused(&h, &unsigned, "no signature").await;
    let unsecured = |alg: &str| {
        format!(
            "{}.{}",
            b64(json!({ "alg": alg, "typ": "at+jwt" }).to_string()),
            b64(claims(&h, "sub-alice").to_string())
        )
    };
    h.mock.st().algorithms.push("none".into());
    refused(&h, &format!("{}.", unsecured("none")), "alg none").await;
    h.mock.st().algorithms.push("HS256".into());
    let input = unsecured("HS256");
    let mac = hmac_sha256(CLIENT_SECRET.as_bytes(), input.as_bytes());
    refused(&h, &format!("{input}.{}", b64(mac)), "HS256, client secret").await;

    for garbage in ["x", "a.b.c", "tdm_0123456789"] {
        refused(&h, garbage, garbage).await;
    }
    let r = ask(&h, None, Some(SITE), None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        header_of(&r, header::ACCESS_CONTROL_ALLOW_ORIGIN),
        Some(SITE)
    );

    // And the honest token still works, in each accepted form.
    assert_eq!(actions(&h, "sub-alice").await, locked());
    for (case, c) in [
        ("audience as a string", changed("aud", json!(AUDIENCE))),
        ("only scope", changed("scp", Value::Null)),
        ("only scp", changed("scope", Value::Null)),
        ("scp as a string", {
            let mut c = changed("scope", Value::Null);
            c["scp"] = json!("openid attention.read");
            c
        }),
        (
            "scope among others",
            changed("scope", json!("openid attention.read")),
        ),
        ("no nbf", changed("nbf", Value::Null)),
    ] {
        let r = ask(&h, Some(&sign(&h, &header(&h), &c)), None, None).await;
        assert_eq!(r.status, StatusCode::OK, "{case}");
        assert_eq!(r.body["actions"], locked(), "{case}");
    }
    let mut media_type = header(&h);
    media_type["typ"] = json!("application/at+jwt");
    let t = sign(&h, &media_type, &claims(&h, "sub-alice"));
    let r = ask(&h, Some(&t), None, None).await;
    assert_eq!(r.status, StatusCode::OK, "application/at+jwt");
}

/// HMAC-SHA256 (RFC 2104), to forge a token with a shared secret.
fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut k = [0u8; 64];
    k[..key.len()].copy_from_slice(key);
    let pad = |b: u8| k.iter().map(|x| x ^ b).collect::<Vec<u8>>();
    let inner = Sha256::new()
        .chain_update(pad(0x36))
        .chain_update(msg)
        .finalize();
    Sha256::new()
        .chain_update(pad(0x5c))
        .chain_update(inner)
        .finalize()
        .to_vec()
}

#[tokio::test]
async fn ecdsa_and_rsa_providers_work_and_algorithms_must_be_announced() {
    for key in [TestKey::p256(), TestKey::rsa()] {
        let h = setup().await;
        h.mock.st().key = key;
        let (_, session) = linked_user(&h, "alice", "sub-alice").await;
        h.setup_vault(&session).await;
        lock(&h, &session).await;
        assert_eq!(actions(&h, "sub-alice").await, locked());
    }
    let h = setup().await;
    h.mock.st().algorithms = vec!["RS256".into()];
    refused(&h, &token(&h, "sub-alice"), "unannounced EdDSA").await;
}

#[tokio::test]
async fn keys_are_fetched_again_at_most_once_a_minute() {
    let h = setup().await;
    assert_eq!(actions(&h, "sub-alice").await, json!([]));
    assert_eq!(h.mock.st().jwks_requests, 1);
    // Unknown key IDs, again and again: the keys were just fetched, so the
    // provider isn't asked again for each.
    let alg = h.mock.st().key.alg();
    for n in 0..5 {
        let hd = json!({ "alg": alg, "kid": format!("unknown-{n}"), "typ": "at+jwt" });
        refused(&h, &sign(&h, &hd, &claims(&h, "sub-alice")), "unknown kid").await;
    }
    let forged = TestKey::ed25519().sign_with(&header(&h), &claims(&h, "sub-alice"));
    refused(&h, &forged, "another key").await;
    assert_eq!(h.mock.st().jwks_requests, 1);
}

#[tokio::test]
async fn an_unreachable_provider_is_503() {
    // Port 9 on loopback: nothing listens there.
    let h = with_attention(
        harness_custom(None, true, |o| o.issuer = "http://127.0.0.1:9".into()).await,
    );
    let r = ask(&h, Some(&token(&h, "sub-alice")), Some(SITE), None).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{:?}", r.body);
    assert_eq!(
        header_of(&r, header::ACCESS_CONTROL_ALLOW_ORIGIN),
        Some(SITE)
    );
    assert_eq!(header_of(&r, header::CACHE_CONTROL), Some("no-store"));
    // What can't be an access token needs no keys: still a 401.
    let r = ask(&h, Some("not-a-token"), Some(SITE), None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

// ---------------------------------------------------------------------------
// Only this token, only here
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cookies_and_api_keys_are_ignored() {
    let h = setup().await;
    let (_, a) = linked_user(&h, "alice", "sub-alice").await;
    let (_, b) = linked_user(&h, "bob", "sub-bob").await;
    h.setup_vault(&a).await;
    h.setup_vault(&b).await;
    lock(&h, &a).await;
    // A session alone isn't enough.
    let r = ask(&h, None, Some(SITE), Some(&a)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // With a token, the token says who it is, not the cookie.
    let r = ask(&h, Some(&token(&h, "sub-bob")), Some(SITE), Some(&a)).await;
    assert_eq!(r.body["actions"], json!([]));
    let r = ask(&h, Some(&token(&h, "sub-alice")), Some(SITE), Some(&b)).await;
    assert_eq!(r.body["actions"], locked());
    // A valid API key isn't one.
    let key = rw_key(&h, &b).await;
    assert_eq!(
        get_with_bearer(&h, PATH, &key).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn the_token_is_refused_on_every_other_route() {
    let h = setup().await;
    let (_, session) = linked_user(&h, "alice", "sub-alice").await;
    h.setup_vault(&session).await;
    let bearer = format!("Bearer {}", token(&h, "sub-alice"));
    for path in [
        "/api/vault",
        "/api/days",
        "/api/entries",
        "/api/summary",
        "/api/keys",
        "/api/passkeys",
        "/api/auth/oidc/identities",
    ] {
        let r = get_with_bearer(&h, path, &bearer).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{path}");
    }
    // Not even with the user's session cookie next to it.
    let r = h
        .send(
            Request::get("/api/vault")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::COOKIE, &session)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // Signed out, as far as the app is concerned.
    let r = get_with_bearer(&h, "/api/auth/status", &bearer).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body["user"].is_null(), "{:?}", r.body);
    let r = h
        .send(
            Request::post("/mcp")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn refusals_here_dont_count_as_api_key_guessing() {
    let h = setup().await;
    let (_, session) = linked_user(&h, "alice", "sub-alice").await;
    h.setup_vault(&session).await;
    let key = rw_key(&h, &session).await;
    for _ in 0..30 {
        refused(&h, "tdm_guess", "guess").await;
    }
    let r = get_with_bearer(&h, "/api/days", &key).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    // The same guesses on another route do count.
    for _ in 0..30 {
        get_with_bearer(&h, "/api/days", "Bearer tdm_guess").await;
    }
    let r = get_with_bearer(&h, "/api/days", &key).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    // And this route still answers.
    assert_eq!(actions(&h, "sub-alice").await, json!([]));
}

// ---------------------------------------------------------------------------
// CORS and caching
// ---------------------------------------------------------------------------

fn assert_cors(r: &Reply, allowed: bool, case: &str) {
    assert_eq!(
        header_of(r, header::ACCESS_CONTROL_ALLOW_ORIGIN),
        allowed.then_some(SITE),
        "{case}"
    );
    assert!(
        r.headers
            .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
            .is_none(),
        "{case}"
    );
    assert!(
        r.headers.get_all(header::VARY).iter().any(|v| v
            .to_str()
            .unwrap()
            .split(',')
            .any(|v| v.trim() == "Origin")),
        "{case}"
    );
    assert_eq!(
        header_of(r, header::CACHE_CONTROL),
        Some("no-store"),
        "{case}"
    );
}

#[tokio::test]
async fn cors_for_the_landing_page_only() {
    let h = setup().await;
    linked_user(&h, "alice", "sub-alice").await;
    let t = token(&h, "sub-alice");
    let r = ask(&h, Some(&t), Some(SITE), None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_cors(&r, true, "200");
    let r = ask(&h, Some("bad"), Some(SITE), None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_cors(&r, true, "401");
    // A foreign origin, a look-alike, or none: no CORS, still `Vary`.
    for origin in [
        Some("https://evil.test"),
        Some("https://devops.lan.evil.test"),
        Some("http://devops.lan"),
        Some("https://devops.lan:8443"),
        Some("https://devops.lan/"),
        Some("null"),
        None,
    ] {
        let r = ask(&h, Some(&t), origin, None).await;
        assert_eq!(r.status, StatusCode::OK);
        assert_cors(&r, false, &format!("{origin:?}"));
    }

    // The preflight needs no token.
    let preflight = |origin: &str| {
        Request::options(PATH)
            .header(header::ORIGIN, origin)
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
            .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "authorization")
            .body(Body::empty())
            .unwrap()
    };
    let r = h.send(preflight(SITE)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_cors(&r, true, "preflight");
    assert_eq!(
        header_of(&r, header::ACCESS_CONTROL_ALLOW_METHODS),
        Some("GET")
    );
    assert_eq!(
        header_of(&r, header::ACCESS_CONTROL_ALLOW_HEADERS),
        Some("authorization")
    );
    let r = h.send(preflight("https://evil.test")).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_cors(&r, false, "foreign preflight");

    // Another method is refused, with the same headers.
    let r = h
        .send(
            Request::post(PATH)
                .header(header::ORIGIN, SITE)
                .header(header::AUTHORIZATION, format!("Bearer {t}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_cors(&r, true, "405");

    // No other route gets CORS, even from the landing page.
    for path in ["/api/health", "/api/auth/status", "/api/vault", "/mcp"] {
        for method in ["GET", "OPTIONS"] {
            let r = h
                .send(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .header(header::ORIGIN, SITE)
                        .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await;
            for name in [
                header::ACCESS_CONTROL_ALLOW_ORIGIN,
                header::ACCESS_CONTROL_ALLOW_METHODS,
                header::ACCESS_CONTROL_ALLOW_HEADERS,
            ] {
                assert!(r.headers.get(&name).is_none(), "{method} {path} {name}");
            }
        }
    }
}

#[tokio::test]
async fn without_the_settings_the_route_is_404() {
    let h = harness().await;
    linked_user(&h, "alice", "sub-alice").await;
    let r = ask(&h, Some(&token(&h, "sub-alice")), Some(SITE), None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(header_of(&r, header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
    let r = h
        .send(
            Request::options(PATH)
                .header(header::ORIGIN, SITE)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(header_of(&r, header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
    assert!(
        r.headers
            .get(header::ACCESS_CONTROL_ALLOW_METHODS)
            .is_none()
    );
}
