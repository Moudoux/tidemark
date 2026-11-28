//! End-to-end tests for single sign-on against an in-process mock OpenID provider.
//! The provider signs ID tokens with a fresh Ed25519 key per test run.

use std::{collections::HashMap, sync::Arc};

use axum::{
    Form, Json, Router,
    body::{Body, to_bytes},
    extract::State,
    http::{HeaderMap, Request, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::Engine;
use openidconnect::{
    AccessToken, Audience, EndUserEmail, IssuerUrl, JsonWebKeyId, Nonce, PrivateSigningKey,
    StandardClaims, SubjectIdentifier,
    core::{
        CoreEdDsaPrivateSigningKey, CoreIdToken, CoreIdTokenClaims, CoreJsonWebKeySet,
        CoreJwsSigningAlgorithm,
    },
};
use rand::RngCore;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use tower::ServiceExt;
use url::Url;

use crate::{
    AppState, auth,
    config::{Config, OidcConfig},
    crypto::{Cipher, random_token, sha256_hex},
    db::{self, Db},
    oidc,
};

const CLIENT_ID: &str = "tidemark-test";
const CLIENT_SECRET: &str = "test-client-secret";
const ORIGIN: &str = "http://localhost:8080";

// ---------------------------------------------------------------------------
// Mock provider
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Grant {
    sub: String,
    /// The nonce to put in the ID token (normally the one from the request).
    nonce: String,
    challenge: String,
    email: String,
}

#[derive(Clone)]
struct Mock {
    issuer: String,
    key_pem: Arc<String>,
    grants: Arc<Mutex<HashMap<String, Grant>>>,
}

fn ed25519_pem() -> String {
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    // PKCS#8 wrapper for a raw Ed25519 private key (RFC 8410).
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(&seed);
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    format!("-----BEGIN PRIVATE KEY-----\n{b64}\n-----END PRIVATE KEY-----\n")
}

impl Mock {
    fn key(&self) -> CoreEdDsaPrivateSigningKey {
        CoreEdDsaPrivateSigningKey::from_ed25519_pem(
            &self.key_pem,
            Some(JsonWebKeyId::new("k1".into())),
        )
        .unwrap()
    }

    async fn grant(&self, code: &str, g: Grant) {
        self.grants.lock().await.insert(code.to_string(), g);
    }
}

async fn discovery(State(m): State<Mock>) -> Json<Value> {
    Json(json!({
        "issuer": m.issuer,
        "authorization_endpoint": format!("{}/authorize", m.issuer),
        "token_endpoint": format!("{}/token", m.issuer),
        "jwks_uri": format!("{}/jwks", m.issuer),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["EdDSA"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic"],
        "code_challenge_methods_supported": ["S256"],
    }))
}

async fn jwks(State(m): State<Mock>) -> Json<CoreJsonWebKeySet> {
    Json(CoreJsonWebKeySet::new(vec![m.key().as_verification_key()]))
}

async fn token(
    State(m): State<Mock>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let bad = |e: &str| (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
    let basic =
        base64::engine::general_purpose::STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"));
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        != Some(&format!("Basic {basic}"))
    {
        return bad("invalid_client");
    }
    if form.get("grant_type").map(String::as_str) != Some("authorization_code")
        || form.get("redirect_uri").map(String::as_str)
            != Some(&format!("{ORIGIN}{}", oidc::CALLBACK_PATH))
    {
        return bad("invalid_request");
    }
    let Some(g) = m
        .grants
        .lock()
        .await
        .remove(form.get("code").map(String::as_str).unwrap_or_default())
    else {
        return bad("invalid_grant");
    };
    let verifier = form.get("code_verifier").cloned().unwrap_or_default();
    let challenge =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier));
    if challenge != g.challenge {
        return bad("invalid_grant");
    }
    let now = chrono::Utc::now();
    let access = AccessToken::new("access-token".into());
    let claims = CoreIdTokenClaims::new(
        IssuerUrl::new(m.issuer.clone()).unwrap(),
        vec![Audience::new(CLIENT_ID.into())],
        now + chrono::Duration::minutes(5),
        now,
        StandardClaims::new(SubjectIdentifier::new(g.sub))
            .set_email(Some(EndUserEmail::new(g.email))),
        Default::default(),
    )
    .set_nonce(Some(Nonce::new(g.nonce)));
    let id_token = CoreIdToken::new(
        claims,
        &m.key(),
        CoreJwsSigningAlgorithm::EdDsa,
        Some(&access),
        None,
    )
    .unwrap();
    Json(json!({
        "access_token": access.secret(),
        "token_type": "Bearer",
        "expires_in": 300,
        "id_token": id_token.to_string(),
    }))
    .into_response()
}

async fn spawn_mock() -> Mock {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let mock = Mock {
        issuer,
        key_pem: Arc::new(ed25519_pem()),
        grants: Arc::default(),
    };
    let app = Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/jwks", get(jwks))
        .route("/token", post(token))
        .with_state(mock.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    mock
}

// ---------------------------------------------------------------------------
// Tidemark under test
// ---------------------------------------------------------------------------

struct Harness {
    state: AppState,
    mock: Mock,
    _dir: TempDir,
}

struct TempDir(std::path::PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config(issuer: &str, setup_token: Option<&str>, passkey_login: bool) -> Config {
    let rp_origin: Url = ORIGIN.parse().unwrap();
    Config {
        bind: "127.0.0.1:0".into(),
        database_url: String::new(),
        rp_id: "localhost".into(),
        rp_name: "Tidemark".into(),
        rp_origin,
        extra_origins: vec![],
        static_dir: "./static".into(),
        setup_token: setup_token.map(str::to_string),
        session_days: 30,
        cookie_secure: false,
        passkey_login,
        oidc: Some(OidcConfig {
            issuer: issuer.to_string(),
            client_id: CLIENT_ID.into(),
            client_secret: CLIENT_SECRET.into(),
            scopes: vec!["openid".into(), "profile".into(), "email".into()],
            provider_name: "Pocket ID".into(),
            ca_file: None,
        }),
    }
}

async fn harness_with(setup_token: Option<&str>, passkey_login: bool) -> Harness {
    let mock = spawn_mock().await;
    let dir = std::env::temp_dir().join(format!("tidemark-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = config(&mock.issuer, setup_token, passkey_login);
    cfg.database_url = format!("sqlite://{}", dir.join("t.db").display());
    let db = Db::connect(&cfg.database_url).await.unwrap();
    let provider =
        oidc::Provider::new(cfg.oidc.as_ref().unwrap(), cfg.oidc_redirect_url()).unwrap();
    let state = AppState {
        db,
        cipher: Cipher::from_key(&[7u8; 32]).unwrap(),
        webauthn: Arc::new(auth::build_webauthn(&cfg).unwrap()),
        ceremonies: auth::Ceremonies::default(),
        config: Arc::new(cfg),
        oidc: Some(Arc::new(provider)),
    };
    Harness {
        state,
        mock,
        _dir: TempDir(dir),
    }
}

async fn harness() -> Harness {
    harness_with(None, true).await
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Reply {
    fn location(&self) -> &str {
        self.headers
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    }

    fn set_cookie(&self, name: &str) -> Option<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|c| c.starts_with(&format!("{name}=")))
            .map(str::to_string)
    }

    /// The value of a cookie that was set (not removed).
    fn cookie_value(&self, name: &str) -> Option<String> {
        let c = self.set_cookie(name)?;
        let v = c.split(';').next()?.split_once('=')?.1.to_string();
        (!v.is_empty()).then_some(v)
    }
}

impl Harness {
    async fn send(&self, req: Request<Body>) -> Reply {
        let res = crate::router(self.state.clone())
            .oneshot(req)
            .await
            .unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = to_bytes(res.into_body(), 1 << 20).await.unwrap();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Reply {
            status,
            headers,
            body,
        }
    }

    async fn post(&self, path: &str, body: Value, cookie: Option<&str>) -> Reply {
        let mut req = Request::post(path)
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(c) = cookie {
            req = req.header(header::COOKIE, c);
        }
        self.send(req.body(Body::from(body.to_string())).unwrap())
            .await
    }

    async fn get(&self, path: &str, cookie: Option<&str>) -> Reply {
        let mut req = Request::get(path);
        if let Some(c) = cookie {
            req = req.header(header::COOKIE, c);
        }
        self.send(req.body(Body::empty()).unwrap()).await
    }

    /// Start a flow; returns (flow cookie, state, nonce, code_challenge).
    async fn start(&self, body: Value, session: Option<&str>) -> (String, String, String, String) {
        let r = self.post("/api/auth/oidc/start", body, session).await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        let set = r.set_cookie(oidc::FLOW_COOKIE).expect("flow cookie");
        assert!(set.contains("SameSite=Lax"), "{set}");
        assert!(set.contains("HttpOnly"), "{set}");
        assert!(
            set.contains(&format!("Path={}", oidc::CALLBACK_PATH)),
            "{set}"
        );
        let flow = r.cookie_value(oidc::FLOW_COOKIE).unwrap();

        let url: Url = r.body["url"].as_str().unwrap().parse().unwrap();
        assert!(
            url.as_str()
                .starts_with(&format!("{}/authorize?", self.mock.issuer))
        );
        let q: HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["client_id"], CLIENT_ID);
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(
            q["redirect_uri"],
            format!("{ORIGIN}{}", oidc::CALLBACK_PATH)
        );
        let scopes: Vec<&str> = q["scope"].split(' ').collect();
        assert!(scopes.contains(&"openid") && scopes.contains(&"email"));
        (
            flow,
            q["state"].clone(),
            q["nonce"].clone(),
            q["code_challenge"].clone(),
        )
    }

    async fn callback(&self, flow: &str, code: &str, state: &str) -> Reply {
        self.get(
            &format!("/api/auth/oidc/callback?code={code}&state={state}"),
            Some(&format!("{}={flow}", oidc::FLOW_COOKIE)),
        )
        .await
    }

    /// A complete, honest round trip for `sub`.
    async fn round_trip(&self, body: Value, session: Option<&str>, sub: &str) -> Reply {
        let (flow, state, nonce, challenge) = self.start(body, session).await;
        let code = random_token(12);
        self.mock
            .grant(
                &code,
                Grant {
                    sub: sub.into(),
                    nonce,
                    challenge,
                    email: format!("{sub}@example.com"),
                },
            )
            .await;
        self.callback(&flow, &code, &state).await
    }

    async fn make_user(&self, username: &str) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        self.state
            .db
            .create_user(&id, username, username)
            .await
            .unwrap();
        id
    }

    async fn session_for(&self, user_id: &str) -> String {
        let token = random_token(32);
        self.state
            .db
            .create_session(&sha256_hex(&token), user_id, db::now() + 3600)
            .await
            .unwrap();
        format!("{}={token}", auth::SESSION_COOKIE)
    }
}

fn session_cookie(r: &Reply) -> Option<String> {
    let set = r.set_cookie(auth::SESSION_COOKIE)?;
    assert!(set.contains("SameSite=Strict"), "{set}");
    assert!(set.contains("HttpOnly"), "{set}");
    r.cookie_value(auth::SESSION_COOKIE)
        .map(|v| format!("{}={v}", auth::SESSION_COOKIE))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn state_mismatch_is_rejected() {
    let h = harness().await;
    let user = h.make_user("me").await;
    let session = h.session_for(&user).await;
    h.round_trip(json!({ "mode": "link" }), Some(&session), "alice")
        .await;

    let (flow, _state, nonce, challenge) = h.start(json!({ "mode": "login" }), None).await;
    h.mock
        .grant(
            "c1",
            Grant {
                sub: "alice".into(),
                nonce,
                challenge,
                email: "a@example.com".into(),
            },
        )
        .await;
    let r = h.callback(&flow, "c1", "not-the-state").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/?sso_error=state");
    assert!(session_cookie(&r).is_none());
    // The flow cookie is single use: it's cleared even on failure.
    assert!(r.set_cookie(oidc::FLOW_COOKIE).is_some());
    assert!(r.cookie_value(oidc::FLOW_COOKIE).is_none());
}

#[tokio::test]
async fn nonce_mismatch_is_rejected() {
    let h = harness().await;
    let user = h.make_user("me").await;
    let session = h.session_for(&user).await;
    h.round_trip(json!({ "mode": "link" }), Some(&session), "alice")
        .await;

    let (flow, state, _nonce, challenge) = h.start(json!({ "mode": "login" }), None).await;
    h.mock
        .grant(
            "c1",
            Grant {
                sub: "alice".into(),
                nonce: "replayed-nonce".into(),
                challenge,
                email: "a@example.com".into(),
            },
        )
        .await;
    let r = h.callback(&flow, "c1", &state).await;
    assert_eq!(r.location(), "/?sso_error=failed");
    assert!(session_cookie(&r).is_none());
}

#[tokio::test]
async fn missing_or_forged_flow_cookie_is_rejected() {
    let h = harness().await;
    let r = h.get("/api/auth/oidc/callback?code=x&state=y", None).await;
    assert_eq!(r.location(), "/?sso_error=expired");
    let r = h
        .get(
            "/api/auth/oidc/callback?code=x&state=y",
            Some(&format!("{}=Zm9yZ2Vk", oidc::FLOW_COOKIE)),
        )
        .await;
    assert_eq!(r.location(), "/?sso_error=expired");
    assert!(session_cookie(&r).is_none());
}

#[tokio::test]
async fn provider_error_is_reported() {
    let h = harness().await;
    let (flow, state, _, _) = h.start(json!({ "mode": "login" }), None).await;
    let r = h
        .get(
            &format!("/api/auth/oidc/callback?error=access_denied&state={state}"),
            Some(&format!("{}={flow}", oidc::FLOW_COOKIE)),
        )
        .await;
    assert_eq!(r.location(), "/?sso_error=denied");
}

#[tokio::test]
async fn unlinked_identity_is_rejected() {
    let h = harness().await;
    // An owner exists (same email as the identity, which must not matter).
    let owner = h.make_user("alice").await;
    let r = h
        .round_trip(json!({ "mode": "login" }), None, "alice")
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/?sso_error=not_linked");
    assert!(session_cookie(&r).is_none());
    assert!(
        h.state
            .db
            .list_oidc_identities(&owner)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn linking_then_signing_in_keeps_the_diary() {
    let h = harness().await;
    let owner = h.make_user("me").await;
    // An existing encrypted entry, written before single sign-on existed.
    let entry = json!({ "mood": 4, "journal": "a quiet day" });
    let sealed = h
        .state
        .cipher
        .encrypt_json(&format!("entry:{owner}:2026-11-01"), &entry)
        .unwrap();
    h.state
        .db
        .upsert_entry(&owner, "2026-11-01", sealed)
        .await
        .unwrap();

    // Linking needs a signed-in session.
    let r = h
        .post("/api/auth/oidc/start", json!({ "mode": "link" }), None)
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    let session = h.session_for(&owner).await;
    let r = h
        .round_trip(json!({ "mode": "link" }), Some(&session), "sub-123")
        .await;
    assert_eq!(r.location(), "/settings?sso=linked");
    assert!(
        session_cookie(&r).is_none(),
        "linking doesn't start a new session"
    );

    let ids = h.get("/api/auth/oidc/identities", Some(&session)).await;
    assert_eq!(ids.body[0]["label"], "sub-123@example.com");
    assert_eq!(ids.body[0]["active"], true);
    assert_eq!(ids.body[0]["issuer"], h.mock.issuer.as_str());

    // Linking a second identity from the same provider is refused.
    let r = h
        .round_trip(json!({ "mode": "link" }), Some(&session), "sub-456")
        .await;
    assert_eq!(r.location(), "/settings?sso_error=already");

    // Now the linked identity signs in to the same account.
    let r = h
        .round_trip(json!({ "mode": "login" }), None, "sub-123")
        .await;
    assert_eq!(r.location(), "/");
    let sso_session = session_cookie(&r).expect("session");
    let status = h.get("/api/auth/status", Some(&sso_session)).await;
    assert_eq!(status.body["authenticated"], true);
    assert_eq!(status.body["user"]["id"], owner.as_str());
    assert_eq!(status.body["sso"]["provider_name"], "Pocket ID");

    // ...and sees the old entry, decrypted with the same server key.
    let got = h.get("/api/entries/2026-11-01", Some(&sso_session)).await;
    assert_eq!(got.status, StatusCode::OK, "{:?}", got.body);
    assert_eq!(got.body["journal"], "a quiet day");

    // Another account can't link an identity that's already taken.
    let other = h.make_user("other").await;
    let other_session = h.session_for(&other).await;
    let r = h
        .round_trip(json!({ "mode": "link" }), Some(&other_session), "sub-123")
        .await;
    assert_eq!(r.location(), "/settings?sso_error=taken");
}

#[tokio::test]
async fn cannot_unlink_the_only_way_in() {
    let h = harness().await;
    let owner = h.make_user("me").await;
    let session = h.session_for(&owner).await;
    h.round_trip(json!({ "mode": "link" }), Some(&session), "sub-1")
        .await;
    let ids = h.get("/api/auth/oidc/identities", Some(&session)).await;
    let id = ids.body[0]["id"].as_str().unwrap().to_string();
    // No passkeys: unlinking would lock the owner out.
    let req = Request::delete(format!("/api/auth/oidc/identities/{id}"))
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &session)
        .body(Body::empty())
        .unwrap();
    let r = h.send(req).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn first_owner_setup_through_sso() {
    let h = harness_with(Some("let-me-in"), true).await;

    let status = h.get("/api/auth/status", None).await;
    assert_eq!(status.body["setup_required"], true);
    assert_eq!(status.body["setup_token_required"], true);

    let r = h
        .post(
            "/api/auth/oidc/start",
            json!({ "mode": "setup", "setup_token": "wrong" }),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    let r = h
        .round_trip(
            json!({ "mode": "setup", "setup_token": "let-me-in", "display_name": "Alex" }),
            None,
            "owner-sub",
        )
        .await;
    assert_eq!(r.location(), "/");
    let session = session_cookie(&r).expect("session");
    let status = h.get("/api/auth/status", Some(&session)).await;
    assert_eq!(status.body["user"]["display_name"], "Alex");
    assert_eq!(status.body["setup_required"], false);

    // Registration is closed now, for SSO and passkeys alike.
    let r = h
        .post(
            "/api/auth/oidc/start",
            json!({ "mode": "setup", "setup_token": "let-me-in" }),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = h
        .post(
            "/api/auth/register/start",
            json!({ "setup_token": "let-me-in" }),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // And the owner signs in again with the same identity.
    let r = h
        .round_trip(json!({ "mode": "login" }), None, "owner-sub")
        .await;
    assert_eq!(r.location(), "/");
    assert!(session_cookie(&r).is_some());
}

#[tokio::test]
async fn setup_flow_started_twice_creates_one_owner() {
    let h = harness().await;
    let (flow_a, state_a, nonce_a, ch_a) = h.start(json!({ "mode": "setup" }), None).await;
    let (flow_b, state_b, nonce_b, ch_b) = h.start(json!({ "mode": "setup" }), None).await;
    for (code, sub, nonce, challenge) in
        [("a", "sub-a", nonce_a, ch_a), ("b", "sub-b", nonce_b, ch_b)]
    {
        h.mock
            .grant(
                code,
                Grant {
                    sub: sub.into(),
                    nonce,
                    challenge,
                    email: format!("{sub}@example.com"),
                },
            )
            .await;
    }
    assert_eq!(h.callback(&flow_a, "a", &state_a).await.location(), "/");
    let r = h.callback(&flow_b, "b", &state_b).await;
    assert_eq!(r.location(), "/?sso_error=closed");
    assert!(session_cookie(&r).is_none());
    assert_eq!(h.state.db.count_users().await.unwrap(), 1);
}

#[tokio::test]
async fn cross_origin_start_is_rejected() {
    let h = harness().await;
    let req = Request::post("/api/auth/oidc/start")
        .header(header::ORIGIN, "https://evil.example")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "mode": "login" }).to_string()))
        .unwrap();
    assert_eq!(h.send(req).await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn passkey_login_can_be_turned_off() {
    let h = harness_with(None, false).await;
    let status = h.get("/api/auth/status", None).await;
    assert_eq!(status.body["passkey_login"], false);
    let r = h.post("/api/auth/login/start", json!(null), None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // First-run setup has to go through SSO too.
    let r = h.post("/api/auth/register/start", json!({}), None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn login_links_work_once() {
    let h = harness_with(None, false).await;
    let owner = h.make_user("me").await;
    let token = random_token(32);
    h.state
        .db
        .insert_login_token(&sha256_hex(&token), &owner, db::now() + 60)
        .await
        .unwrap();
    let r = h
        .post("/api/auth/login-link", json!({ "token": token }), None)
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(session_cookie(&r).is_some());
    let r = h
        .post("/api/auth/login-link", json!({ "token": token }), None)
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // Expired links don't work either.
    let old = random_token(32);
    h.state
        .db
        .insert_login_token(&sha256_hex(&old), &owner, db::now() - 1)
        .await
        .unwrap();
    let r = h
        .post("/api/auth/login-link", json!({ "token": old }), None)
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[test]
fn ca_file_must_hold_certificates() {
    let dir = std::env::temp_dir().join(format!("tidemark-ca-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let _cleanup = TempDir(dir.clone());
    let mut cfg = config("https://auth.example.com", None, true).oidc.unwrap();

    cfg.ca_file = Some(dir.join("missing.pem"));
    assert!(oidc::Provider::new(&cfg, "https://x/cb".into()).is_err());

    let empty = dir.join("empty.pem");
    std::fs::write(&empty, "not a certificate\n").unwrap();
    cfg.ca_file = Some(empty);
    assert!(oidc::Provider::new(&cfg, "https://x/cb".into()).is_err());
}

#[tokio::test]
async fn upgrade_from_v1_keeps_everything() {
    let dir = std::env::temp_dir().join(format!("tidemark-upgrade-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let _cleanup = TempDir(dir.clone());
    let url = format!("sqlite://{}", dir.join("t.db").display());
    let cipher = Cipher::from_key(&[7u8; 32]).unwrap();

    // Build a database as v1 left it: undo migration 2, then add real data.
    let db = Db::connect(&url).await.unwrap();
    for stmt in [
        "DROP TABLE oidc_identities",
        "DROP TABLE login_tokens",
        "DELETE FROM schema_migrations WHERE version = 2",
    ] {
        sqlx::query(stmt).execute(&db.pool).await.unwrap();
    }
    db.create_user("u1", "me", "Me").await.unwrap();
    db.insert_passkey(
        "pk1",
        "u1",
        "Phone",
        cipher.encrypt("passkey:pk1", b"{}").unwrap(),
    )
    .await
    .unwrap();
    db.create_session("hash", "u1", db::now() + 3600)
        .await
        .unwrap();
    db.insert_api_key("k1", "u1", "Claude", "tdm_abc", "khash", "read")
        .await
        .unwrap();
    let sealed = cipher.encrypt("entry:u1:2026-01-01", b"secret").unwrap();
    db.upsert_entry("u1", "2026-01-01", sealed.clone())
        .await
        .unwrap();
    db.pool.close().await;

    // Reopen: migration 2 runs and nothing else changes.
    let db = Db::connect(&url).await.unwrap();
    assert_eq!(db.count_users().await.unwrap(), 1);
    assert_eq!(db.list_passkeys("u1").await.unwrap().len(), 1);
    assert_eq!(
        db.session_user("hash").await.unwrap().as_deref(),
        Some("u1")
    );
    assert!(db.find_api_key("khash").await.unwrap().is_some());
    let entry = db.get_entry("u1", "2026-01-01").await.unwrap().unwrap();
    assert_eq!(entry.data, sealed);
    assert_eq!(
        cipher.decrypt("entry:u1:2026-01-01", &entry.data).unwrap(),
        b"secret"
    );
    assert!(db.list_oidc_identities("u1").await.unwrap().is_empty());
}
