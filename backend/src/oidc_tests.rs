//! End-to-end tests for single sign-on against an in-process mock OpenID
//! provider, which signs ID tokens with aws-lc-rs keys (Ed25519 by default,
//! ECDSA P-256 or RSA where a test says so). The ID token checks themselves
//! are also tested one by one in `oidc/client_tests.rs`.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
};

use aws_lc_rs::{
    rand::SystemRandom,
    rsa::KeySize,
    signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RSA_PKCS1_SHA256,
        RsaKeyPair,
    },
};
use axum::{
    Form, Json, Router,
    body::{Body, to_bytes},
    extract::State,
    http::{HeaderMap, Request, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256, Sha512};
use tower::ServiceExt;
use url::Url;

use crate::{
    AppState, auth,
    config::{Config, OidcConfig},
    crypto::{Cipher, random_token, sha256_hex},
    db::{self, Db},
    oidc,
};

pub(crate) const CLIENT_ID: &str = "tidemark-test";
pub(crate) const CLIENT_SECRET: &str = "test-client-secret";
pub(crate) const ORIGIN: &str = "http://localhost:8080";

// ---------------------------------------------------------------------------
// Signing keys
// ---------------------------------------------------------------------------

pub(crate) fn b64(data: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// A provider's signing key.
pub(crate) enum TestKey {
    Ed25519(Ed25519KeyPair),
    P256(EcdsaKeyPair),
    Rsa(RsaKeyPair),
}

impl TestKey {
    pub(crate) fn ed25519() -> Self {
        Self::Ed25519(Ed25519KeyPair::generate().unwrap())
    }

    pub(crate) fn p256() -> Self {
        Self::P256(EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap())
    }

    pub(crate) fn rsa() -> Self {
        Self::Rsa(RsaKeyPair::generate(KeySize::Rsa2048).unwrap())
    }

    pub(crate) fn alg(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => "EdDSA",
            Self::P256(_) => "ES256",
            Self::Rsa(_) => "RS256",
        }
    }

    pub(crate) fn jwk(&self, kid: &str) -> Value {
        let mut jwk = match self {
            Self::Ed25519(k) => {
                json!({ "kty": "OKP", "crv": "Ed25519", "x": b64(k.public_key()) })
            }
            Self::P256(k) => {
                // An uncompressed point: 4, x, y.
                let p = k.public_key().as_ref();
                json!({ "kty": "EC", "crv": "P-256", "x": b64(&p[1..33]), "y": b64(&p[33..]) })
            }
            Self::Rsa(k) => {
                let n = k.public_key().modulus().big_endian_without_leading_zero();
                let e = k.public_key().exponent().big_endian_without_leading_zero();
                json!({ "kty": "RSA", "n": b64(n), "e": b64(e) })
            }
        };
        jwk["kid"] = json!(kid);
        jwk["use"] = json!("sig");
        jwk["alg"] = json!(self.alg());
        jwk
    }

    pub(crate) fn sign(&self, kid: &str, claims: &Value) -> String {
        self.sign_with(
            &json!({ "alg": self.alg(), "kid": kid, "typ": "JWT" }),
            claims,
        )
    }

    pub(crate) fn sign_with(&self, header: &Value, claims: &Value) -> String {
        let input = format!("{}.{}", b64(header.to_string()), b64(claims.to_string()));
        let rng = SystemRandom::new();
        let signature = match self {
            Self::Ed25519(k) => k.sign(input.as_bytes()).as_ref().to_vec(),
            Self::P256(k) => k.sign(&rng, input.as_bytes()).unwrap().as_ref().to_vec(),
            Self::Rsa(k) => {
                let mut signature = vec![0; k.public_modulus_len()];
                k.sign(&RSA_PKCS1_SHA256, &rng, input.as_bytes(), &mut signature)
                    .unwrap();
                signature
            }
        };
        format!("{input}.{}", b64(signature))
    }

    /// The `at_hash` a provider with this key sends for `access_token`.
    pub(crate) fn at_hash(&self, access_token: &str) -> String {
        let hash = match self {
            Self::Ed25519(_) => Sha512::digest(access_token).to_vec(),
            Self::P256(_) | Self::Rsa(_) => Sha256::digest(access_token).to_vec(),
        };
        b64(&hash[..hash.len() / 2])
    }
}

// ---------------------------------------------------------------------------
// Mock provider
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct Grant {
    sub: String,
    /// The nonce to put in the ID token (normally the one from the request).
    nonce: String,
    challenge: String,
    email: String,
    username: Option<String>,
    groups: Option<Vec<String>>,
}

/// What the provider does; tests change it through `Mock::st`.
pub(crate) struct MockState {
    pub(crate) key: TestKey,
    pub(crate) kid: String,
    /// More keys in the JWKS, besides the signing key.
    extra_keys: Vec<Value>,
    /// Claims to change in every ID token; `null` removes the claim.
    overrides: Map<String, Value>,
    /// What discovery says, if not the default.
    discovery_issuer: Option<String>,
    pub(crate) algorithms: Vec<String>,
    auth_methods: Vec<String>,
    /// Answer the token request with this status instead.
    token_status: Option<StatusCode>,
    /// Sign ID tokens with this key instead (still under `kid`).
    forged_by: Option<TestKey>,
    /// Name this key ID in ID tokens instead.
    token_kid: Option<String>,
    /// Send ID tokens with `alg: none` and no signature.
    unsigned: bool,
    grants: HashMap<String, Grant>,
    discovery_requests: u32,
    pub(crate) jwks_requests: u32,
    token_requests: u32,
}

#[derive(Clone)]
pub(crate) struct Mock {
    pub(crate) issuer: String,
    state: Arc<Mutex<MockState>>,
}

impl Mock {
    pub(crate) fn st(&self) -> MutexGuard<'_, MockState> {
        self.state.lock().unwrap()
    }

    async fn grant(&self, code: &str, g: Grant) {
        self.st().grants.insert(code.to_string(), g);
    }
}

async fn discovery(State(m): State<Mock>) -> Json<Value> {
    let mut st = m.st();
    st.discovery_requests += 1;
    Json(json!({
        "issuer": st.discovery_issuer.clone().unwrap_or_else(|| m.issuer.clone()),
        "authorization_endpoint": format!("{}/authorize", m.issuer),
        "token_endpoint": format!("{}/token", m.issuer),
        "jwks_uri": format!("{}/jwks", m.issuer),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": st.algorithms,
        "token_endpoint_auth_methods_supported": st.auth_methods,
        "code_challenge_methods_supported": ["S256"],
    }))
}

async fn jwks(State(m): State<Mock>) -> Json<Value> {
    let mut st = m.st();
    st.jwks_requests += 1;
    let mut keys = vec![st.key.jwk(&st.kid)];
    keys.extend(st.extra_keys.iter().cloned());
    Json(json!({ "keys": keys }))
}

async fn token(
    State(m): State<Mock>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let bad = |e: &str| (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
    let mut st = m.st();
    st.token_requests += 1;
    if let Some(status) = st.token_status {
        return (status, Json(json!({ "error": "server_error" }))).into_response();
    }
    // client_secret_post when that's all discovery offers, else client_secret_basic.
    let authenticated = if st.auth_methods == ["client_secret_post"] {
        headers.get(header::AUTHORIZATION).is_none()
            && form.get("client_id").map(String::as_str) == Some(CLIENT_ID)
            && form.get("client_secret").map(String::as_str) == Some(CLIENT_SECRET)
    } else {
        let basic = STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"));
        headers
            .get(header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok())
            == Some(&format!("Basic {basic}"))
            && !form.contains_key("client_secret")
    };
    if !authenticated {
        return bad("invalid_client");
    }
    if form.get("grant_type").map(String::as_str) != Some("authorization_code")
        || form.get("redirect_uri").map(String::as_str)
            != Some(&format!("{ORIGIN}{}", oidc::CALLBACK_PATH))
    {
        return bad("invalid_request");
    }
    let Some(g) = st
        .grants
        .remove(form.get("code").map(String::as_str).unwrap_or_default())
    else {
        return bad("invalid_grant");
    };
    let verifier = form.get("code_verifier").cloned().unwrap_or_default();
    if b64(Sha256::digest(verifier)) != g.challenge {
        return bad("invalid_grant");
    }
    let now = db::now();
    let access = "access-token";
    let mut claims = json!({
        "iss": m.issuer, "aud": CLIENT_ID, "sub": g.sub, "nonce": g.nonce,
        "iat": now, "exp": now + 300, "email": g.email,
        "at_hash": st.key.at_hash(access),
    });
    if let Some(u) = g.username {
        claims["preferred_username"] = json!(u);
    }
    if let Some(groups) = g.groups {
        claims["groups"] = json!(groups);
    }
    let claims = claims.as_object_mut().unwrap();
    for (name, value) in &st.overrides {
        if value.is_null() {
            claims.remove(name);
        } else {
            claims.insert(name.clone(), value.clone());
        }
    }
    let claims = Value::Object(claims.clone());
    let kid = st.token_kid.clone().unwrap_or_else(|| st.kid.clone());
    let id_token = if st.unsigned {
        format!("{}.{}.", b64(r#"{"alg":"none"}"#), b64(claims.to_string()))
    } else {
        st.forged_by.as_ref().unwrap_or(&st.key).sign(&kid, &claims)
    };
    Json(json!({
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": 300,
        "id_token": id_token,
    }))
    .into_response()
}

async fn spawn_mock() -> Mock {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let mock = Mock {
        issuer,
        state: Arc::new(Mutex::new(MockState {
            key: TestKey::ed25519(),
            kid: "k1".into(),
            extra_keys: vec![],
            overrides: Map::new(),
            discovery_issuer: None,
            algorithms: vec!["EdDSA".into(), "ES256".into(), "RS256".into()],
            auth_methods: vec!["client_secret_basic".into()],
            token_status: None,
            forged_by: None,
            token_kid: None,
            unsigned: false,
            grants: HashMap::new(),
            discovery_requests: 0,
            jwks_requests: 0,
            token_requests: 0,
        })),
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

pub(crate) struct Harness {
    pub(crate) state: AppState,
    pub(crate) mock: Mock,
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
            auto_register: false,
            allowed_groups: vec![],
        }),
        trusted_proxies: Default::default(),
        attention: None,
    }
}

/// A new, empty database: a SQLite file in `dir`, or with
/// `TIDEMARK_TEST_POSTGRES` (`postgres://user:password@host:port`, a throwaway
/// server) a database there, to run the suite against Postgres.
pub(crate) async fn fresh_database(dir: &std::path::Path) -> String {
    let Ok(server) = std::env::var("TIDEMARK_TEST_POSTGRES") else {
        return format!("sqlite://{}", dir.join("t.db").display());
    };
    use sqlx::{AssertSqlSafe, Connection, Executor};
    sqlx::any::install_default_drivers();
    let name = format!("t_{}", uuid::Uuid::new_v4().simple());
    let mut conn = sqlx::AnyConnection::connect(&format!("{server}/postgres"))
        .await
        .unwrap();
    conn.execute(AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .await
        .unwrap();
    format!("{server}/{name}")
}

async fn harness_with(setup_token: Option<&str>, passkey_login: bool) -> Harness {
    harness_custom(setup_token, passkey_login, |_| {}).await
}

/// `tweak` adjusts the single sign-on settings (auto-register, groups).
pub(crate) async fn harness_custom(
    setup_token: Option<&str>,
    passkey_login: bool,
    tweak: impl FnOnce(&mut OidcConfig),
) -> Harness {
    let mock = spawn_mock().await;
    let dir = std::env::temp_dir().join(format!("tidemark-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = config(&mock.issuer, setup_token, passkey_login);
    tweak(cfg.oidc.as_mut().unwrap());
    cfg.database_url = fresh_database(&dir).await;
    let db = Db::connect(&cfg.database_url).await.unwrap();
    let provider =
        oidc::Provider::new(cfg.oidc.as_ref().unwrap(), cfg.oidc_redirect_url()).unwrap();
    let state = AppState {
        db,
        cipher: Cipher::from_key(&[7u8; 32]).unwrap(),
        keyring: crate::vault::Keyring::default(),
        webauthn: Arc::new(auth::build_webauthn(&cfg).unwrap()),
        ceremonies: auth::Ceremonies::default(),
        config: Arc::new(cfg),
        oidc: Some(Arc::new(provider)),
        bearer_failures: Arc::default(),
    };
    Harness {
        state,
        mock,
        _dir: TempDir(dir),
    }
}

pub(crate) async fn harness() -> Harness {
    harness_with(None, true).await
}

pub(crate) struct Reply {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Value,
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
    pub(crate) async fn send(&self, req: Request<Body>) -> Reply {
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

    pub(crate) async fn post(&self, path: &str, body: Value, cookie: Option<&str>) -> Reply {
        let mut req = Request::post(path)
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(c) = cookie {
            req = req.header(header::COOKIE, c);
        }
        self.send(req.body(Body::from(body.to_string())).unwrap())
            .await
    }

    pub(crate) async fn get(&self, path: &str, cookie: Option<&str>) -> Reply {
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
                    ..Default::default()
                },
            )
            .await;
        self.callback(&flow, &code, &state).await
    }

    /// A round trip where the provider's ID token carries `grant`'s claims.
    async fn round_trip_as(&self, body: Value, session: Option<&str>, grant: Grant) -> Reply {
        let (flow, state, nonce, challenge) = self.start(body, session).await;
        let code = random_token(12);
        self.mock
            .grant(
                &code,
                Grant {
                    nonce,
                    challenge,
                    ..grant
                },
            )
            .await;
        self.callback(&flow, &code, &state).await
    }

    pub(crate) async fn make_user(&self, username: &str) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        self.state
            .db
            .create_user(&id, username, username)
            .await
            .unwrap();
        id
    }

    /// Set up the session's diary encryption with a passphrase; returns the recovery code.
    pub(crate) async fn setup_vault(&self, session: &str) -> String {
        let r = self
            .post(
                "/api/vault/passphrase",
                json!({ "passphrase": TEST_PASSPHRASE }),
                Some(session),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        r.body["recovery_code"].as_str().unwrap().to_string()
    }

    pub(crate) async fn session_for(&self, user_id: &str) -> String {
        let token = random_token(32);
        self.state
            .db
            .create_session(&sha256_hex(&token), user_id, db::now() + 3600)
            .await
            .unwrap();
        format!("{}={token}", auth::SESSION_COOKIE)
    }
}

pub(crate) const TEST_PASSPHRASE: &str = "correct horse battery staple";

pub(crate) fn session_cookie(r: &Reply) -> Option<String> {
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
                ..Default::default()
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
                ..Default::default()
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

    // The old entry waits for the user to set up their own key...
    let got = h.get("/api/entries/2026-11-01", Some(&sso_session)).await;
    assert_eq!(got.status, StatusCode::LOCKED);
    assert_eq!(got.body["code"], "vault_setup_required");
    assert_eq!(status.body["vault"], "setup");
    h.setup_vault(&sso_session).await;
    // ...and is moved to it, readable as before.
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
                    ..Default::default()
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
    // As v1 wrote it: only the v1 columns.
    sqlx::query(
        "INSERT INTO api_keys (id, user_id, name, prefix, key_hash, scope, created_at) VALUES ('k1', 'u1', 'Claude', 'tdm_abc', 'khash', 'read', 1)",
    )
    .execute(&db.pool)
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
        *cipher.decrypt("entry:u1:2026-01-01", &entry.data).unwrap(),
        b"secret"
    );
    assert!(db.list_oidc_identities("u1").await.unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// Auto-registration and allowed groups
// ---------------------------------------------------------------------------

fn who(sub: &str, username: Option<&str>, email: &str) -> Grant {
    Grant {
        sub: sub.into(),
        email: email.into(),
        username: username.map(str::to_string),
        ..Default::default()
    }
}

async fn auto_harness() -> Harness {
    harness_custom(None, true, |o| o.auto_register = true).await
}

async fn username_of(h: &Harness, session: &str) -> (String, String) {
    let s = h.get("/api/auth/status", Some(session)).await;
    (
        s.body["user"]["id"].as_str().unwrap().to_string(),
        s.body["user"]["username"].as_str().unwrap().to_string(),
    )
}

#[tokio::test]
async fn auto_register_off_creates_nothing() {
    let h = harness().await;
    h.make_user("owner").await;
    let r = h
        .round_trip_as(
            json!({ "mode": "login" }),
            None,
            who("new", Some("bob"), "bob@x"),
        )
        .await;
    assert_eq!(r.location(), "/?sso_error=not_linked");
    assert!(session_cookie(&r).is_none());
    assert_eq!(h.state.db.count_users().await.unwrap(), 1);
}

#[tokio::test]
async fn auto_register_creates_a_separate_empty_account() {
    let h = auto_harness().await;
    let owner = h.make_user("owner").await;
    let sealed = h
        .state
        .cipher
        .encrypt_json(
            &format!("entry:{owner}:2026-11-01"),
            &json!({ "mood": 2, "journal": "owner's day" }),
        )
        .unwrap();
    h.state
        .db
        .upsert_entry(&owner, "2026-11-01", sealed)
        .await
        .unwrap();

    let r = h
        .round_trip_as(
            json!({ "mode": "login" }),
            None,
            who("new-sub", Some("Bob"), "bob@example.com"),
        )
        .await;
    assert_eq!(r.location(), "/");
    let session = session_cookie(&r).expect("session");
    let (id, username) = username_of(&h, &session).await;
    assert_ne!(id, owner);
    assert_eq!(username, "bob");
    assert_eq!(h.state.db.count_users().await.unwrap(), 2);
    h.setup_vault(&session).await;

    // Their own, empty diary.
    let list = h
        .get("/api/entries?from=2026-01-01&to=2026-12-31", Some(&session))
        .await;
    assert_eq!(list.body, json!([]));
    assert_eq!(
        h.get("/api/entries/2026-11-01", Some(&session))
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    // The identity is linked (email stored encrypted, shown back as the label).
    let ids = h.get("/api/auth/oidc/identities", Some(&session)).await;
    assert_eq!(ids.body[0]["label"], "bob@example.com");
    let raw = h.state.db.list_oidc_identities(&id).await.unwrap();
    assert!(!String::from_utf8_lossy(&raw[0].label).contains("bob@example.com"));

    // Signing in again reuses the account.
    let r = h
        .round_trip_as(
            json!({ "mode": "login" }),
            None,
            who("new-sub", Some("bob"), "bob@example.com"),
        )
        .await;
    let (again, _) = username_of(&h, &session_cookie(&r).unwrap()).await;
    assert_eq!(again, id);
    assert_eq!(h.state.db.count_users().await.unwrap(), 2);
}

#[tokio::test]
async fn auto_register_never_makes_the_first_account() {
    let h = auto_harness().await;
    let r = h
        .round_trip_as(
            json!({ "mode": "login" }),
            None,
            who("s", Some("bob"), "b@x"),
        )
        .await;
    assert_eq!(r.location(), "/?sso_error=not_set_up");
    assert!(session_cookie(&r).is_none());
    assert_eq!(h.state.db.count_users().await.unwrap(), 0);
}

#[tokio::test]
async fn auto_register_username_collisions_and_fallbacks() {
    let h = auto_harness().await;
    h.make_user("bob").await;
    let mut names = vec![];
    for (sub, username, email) in [
        ("s1", Some("bob"), "x1@example.com"),
        ("s2", Some("BOB"), "x2@example.com"),
        ("s3", None, "carol.k@example.com"),
        ("8d0c-SUB", None, ""),
    ] {
        let r = h
            .round_trip_as(json!({ "mode": "login" }), None, who(sub, username, email))
            .await;
        names.push(username_of(&h, &session_cookie(&r).unwrap()).await.1);
    }
    assert_eq!(names, ["bob-2", "bob-3", "carol.k", "8d0c-sub"]);
}

#[tokio::test]
async fn no_takeover_through_a_matching_email_or_username() {
    let h = auto_harness().await;
    let owner = h.make_user("alex").await;
    let owner_session = h.session_for(&owner).await;
    // The owner's own identity uses alex@example.com.
    h.round_trip_as(
        json!({ "mode": "link" }),
        Some(&owner_session),
        who("owner-sub", Some("alex"), "alex@example.com"),
    )
    .await;
    h.setup_vault(&owner_session).await;
    let req = Request::put("/api/entries/2026-11-01")
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &owner_session)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "mood": 5, "journal": "private" }).to_string(),
        ))
        .unwrap();
    assert_eq!(h.send(req).await.status, StatusCode::OK);

    // A different subject claiming the same username and email.
    let r = h
        .round_trip_as(
            json!({ "mode": "login" }),
            None,
            who("attacker-sub", Some("alex"), "alex@example.com"),
        )
        .await;
    let session = session_cookie(&r).unwrap();
    let (id, username) = username_of(&h, &session).await;
    assert_ne!(id, owner);
    assert_eq!(username, "alex-2");
    h.setup_vault(&session).await;
    assert_eq!(
        h.get("/api/entries/2026-11-01", Some(&session))
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    // Without auto-registration it simply isn't linked.
    let h2 = harness().await;
    let o2 = h2.make_user("alex").await;
    let s2 = h2.session_for(&o2).await;
    h2.round_trip_as(
        json!({ "mode": "link" }),
        Some(&s2),
        who("owner-sub", Some("alex"), "alex@example.com"),
    )
    .await;
    let r = h2
        .round_trip_as(
            json!({ "mode": "login" }),
            None,
            who("attacker-sub", Some("alex"), "alex@example.com"),
        )
        .await;
    assert_eq!(r.location(), "/?sso_error=not_linked");
}

#[tokio::test]
async fn allowed_groups_gate_every_sign_in() {
    let h = harness_custom(None, true, |o| {
        o.auto_register = true;
        o.allowed_groups = vec!["tidemark".into(), "family".into()];
        o.scopes.push("groups".into());
    })
    .await;
    let owner = h.make_user("owner").await;
    let owner_session = h.session_for(&owner).await;

    let in_group = |sub: &str, groups: &[&str]| Grant {
        groups: Some(groups.iter().map(|g| g.to_string()).collect()),
        ..who(sub, Some(sub), &format!("{sub}@x"))
    };

    // Linking without a group is refused too.
    let r = h
        .round_trip_as(
            json!({ "mode": "link" }),
            Some(&owner_session),
            in_group("owner-sub", &["other"]),
        )
        .await;
    assert_eq!(r.location(), "/settings?sso_error=group");
    let r = h
        .round_trip_as(
            json!({ "mode": "link" }),
            Some(&owner_session),
            in_group("owner-sub", &["family"]),
        )
        .await;
    assert_eq!(r.location(), "/settings?sso=linked");

    // A linked identity that has since left the groups can't sign in.
    let r = h
        .round_trip_as(json!({ "mode": "login" }), None, in_group("owner-sub", &[]))
        .await;
    assert_eq!(r.location(), "/?sso_error=group");
    assert!(session_cookie(&r).is_none());

    // Auto-registration: no groups claim at all → refused, nothing created.
    let r = h
        .round_trip_as(
            json!({ "mode": "login" }),
            None,
            who("stranger", Some("stranger"), "s@x"),
        )
        .await;
    assert_eq!(r.location(), "/?sso_error=group");
    let r = h
        .round_trip_as(
            json!({ "mode": "login" }),
            None,
            in_group("stranger", &["nope"]),
        )
        .await;
    assert_eq!(r.location(), "/?sso_error=group");
    assert_eq!(h.state.db.count_users().await.unwrap(), 1);

    // In an allowed group → account created.
    let r = h
        .round_trip_as(
            json!({ "mode": "login" }),
            None,
            in_group("friend", &["x", "tidemark"]),
        )
        .await;
    assert_eq!(r.location(), "/");
    assert_eq!(h.state.db.count_users().await.unwrap(), 2);
}

// ---------------------------------------------------------------------------
// Isolation between users
// ---------------------------------------------------------------------------

pub(crate) async fn put_entry(
    h: &Harness,
    auth: (&str, &str),
    day: &str,
    journal: &str,
) -> StatusCode {
    let req = Request::put(format!("/api/entries/{day}"))
        .header(header::ORIGIN, ORIGIN)
        .header(auth.0, auth.1)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "mood": 3, "journal": journal }).to_string(),
        ))
        .unwrap();
    h.send(req).await.status
}

pub(crate) async fn delete(h: &Harness, auth: (&str, &str), path: &str) -> StatusCode {
    let req = Request::delete(path)
        .header(header::ORIGIN, ORIGIN)
        .header(auth.0, auth.1)
        .body(Body::empty())
        .unwrap();
    h.send(req).await.status
}

pub(crate) async fn get_with(h: &Harness, auth: (&str, &str), path: &str) -> Reply {
    h.send(
        Request::get(path)
            .header(auth.0, auth.1)
            .body(Body::empty())
            .unwrap(),
    )
    .await
}

pub(crate) async fn mcp(h: &Harness, bearer: &str, name: &str, args: Value) -> String {
    let req = Request::post("/mcp")
        .header(header::AUTHORIZATION, bearer)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": name, "arguments": args } })
                .to_string(),
        ))
        .unwrap();
    let r = h.send(req).await;
    assert_eq!(r.status, StatusCode::OK);
    r.body.to_string()
}

#[tokio::test]
async fn users_are_isolated_over_rest() {
    let h = harness().await;
    let a = h.make_user("a").await;
    let b = h.make_user("b").await;
    let sa = h.session_for(&a).await;
    let sb = h.session_for(&b).await;
    h.setup_vault(&sa).await;
    h.setup_vault(&sb).await;
    let ca = (header::COOKIE.as_str(), sa.as_str());
    let cb = (header::COOKIE.as_str(), sb.as_str());

    assert_eq!(
        put_entry(&h, ca, "2026-11-01", "alpha-secret").await,
        StatusCode::OK
    );
    assert_eq!(
        put_entry(&h, cb, "2026-11-01", "bravo-secret").await,
        StatusCode::OK
    );
    assert_eq!(
        put_entry(&h, cb, "2026-11-02", "bravo-only").await,
        StatusCode::OK
    );

    // Reads only ever show the caller's own data.
    let one = get_with(&h, ca, "/api/entries/2026-11-01").await;
    assert_eq!(one.body["journal"], "alpha-secret");
    for path in [
        "/api/entries?from=2026-11-01&to=2026-11-30",
        "/api/days",
        "/api/summary?from=2026-11-01&to=2026-11-30&today=2026-11-30",
        "/api/export",
    ] {
        let body = get_with(&h, ca, path).await.body.to_string();
        assert!(!body.contains("bravo"), "{path} leaked: {body}");
        assert!(
            !body.contains("2026-11-02"),
            "{path} leaked B's date: {body}"
        );
    }
    assert_eq!(
        get_with(&h, ca, "/api/entries/2026-11-02").await.status,
        StatusCode::NOT_FOUND
    );

    // Writes and deletes only touch the caller's own row.
    assert_eq!(
        put_entry(&h, ca, "2026-11-01", "alpha-edited").await,
        StatusCode::OK
    );
    assert_eq!(
        delete(&h, ca, "/api/entries/2026-11-01").await,
        StatusCode::OK
    );
    assert_eq!(
        delete(&h, ca, "/api/entries/2026-11-02").await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get_with(&h, cb, "/api/entries/2026-11-01").await.body["journal"],
        "bravo-secret"
    );
    assert_eq!(
        get_with(&h, cb, "/api/entries/2026-11-02").await.body["journal"],
        "bravo-only"
    );

    // Profile changes stay with the caller.
    let req = Request::put("/api/profile")
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &sa)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "display_name": "Alpha" }).to_string()))
        .unwrap();
    assert_eq!(h.send(req).await.status, StatusCode::OK);
    assert_eq!(
        h.state.db.get_user(&b).await.unwrap().unwrap().display_name,
        "b"
    );

    // Passkeys, API keys and SSO identities of B are invisible and untouchable to A.
    h.state
        .db
        .insert_passkey(
            "b-pk",
            &b,
            "B's key",
            h.state.cipher.encrypt("passkey:b-pk", b"{}").unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_with(&h, ca, "/api/passkeys").await.body, json!([]));
    assert_eq!(
        delete(&h, ca, "/api/passkeys/b-pk").await,
        StatusCode::NOT_FOUND
    );
    let req = Request::patch("/api/passkeys/b-pk")
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &sa)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "name": "pwned" }).to_string()))
        .unwrap();
    assert_eq!(h.send(req).await.status, StatusCode::NOT_FOUND);
    assert_eq!(
        h.state.db.list_passkeys(&b).await.unwrap()[0].name,
        "B's key"
    );

    let kb = h
        .post(
            "/api/keys",
            key_body("B", json!({ "write": false })),
            Some(&sb),
        )
        .await;
    let kb_id = kb.body["id"].as_str().unwrap().to_string();
    assert_eq!(get_with(&h, ca, "/api/keys").await.body, json!([]));
    assert_eq!(
        delete(&h, ca, &format!("/api/keys/{kb_id}")).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get_with(&h, cb, "/api/keys").await.body[0]["id"],
        kb_id.as_str()
    );

    h.round_trip(json!({ "mode": "link" }), Some(&sb), "b-sub")
        .await;
    let b_ident = get_with(&h, cb, "/api/auth/oidc/identities").await.body[0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        get_with(&h, ca, "/api/auth/oidc/identities").await.body,
        json!([])
    );
    assert_eq!(
        delete(&h, ca, &format!("/api/auth/oidc/identities/{b_ident}")).await,
        StatusCode::NOT_FOUND
    );

    // Signing out A doesn't touch B's session.
    h.post("/api/auth/logout", json!(null), Some(&sa)).await;
    assert_eq!(
        get_with(&h, ca, "/api/days").await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(get_with(&h, cb, "/api/days").await.status, StatusCode::OK);
}

/// A body for `POST /api/keys`: a key that expires in 30 days.
pub(crate) fn key_body(name: &str, permissions: Value) -> Value {
    json!({
        "name": name,
        "expires_at": crate::db::now() + 30 * 86_400,
        "permissions": permissions,
    })
}

/// Make a key with these permissions; returns the `Authorization` value.
pub(crate) async fn key_with(h: &Harness, session: &str, permissions: Value) -> String {
    let r = h
        .post("/api/keys", key_body("k", permissions), Some(session))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    format!("Bearer {}", r.body["key"].as_str().unwrap())
}

pub(crate) async fn rw_key(h: &Harness, session: &str) -> String {
    key_with(h, session, json!({ "write": true })).await
}

#[tokio::test]
async fn users_are_isolated_over_api_keys_and_mcp() {
    let h = harness().await;
    let a = h.make_user("a").await;
    let b = h.make_user("b").await;
    let sa = h.session_for(&a).await;
    let sb = h.session_for(&b).await;
    h.setup_vault(&sa).await;
    h.setup_vault(&sb).await;
    let ca = (header::COOKIE.as_str(), sa.as_str());
    let cb = (header::COOKIE.as_str(), sb.as_str());
    let today = crate::day::Day::today().to_string();
    assert_eq!(
        put_entry(&h, ca, &today, "alpha-secret").await,
        StatusCode::OK
    );
    assert_eq!(
        put_entry(&h, cb, &today, "bravo-secret").await,
        StatusCode::OK
    );

    let ka = rw_key(&h, &sa).await;
    let kb = rw_key(&h, &sb).await;
    let ba = (header::AUTHORIZATION.as_str(), ka.as_str());

    // REST with A's key.
    let body = get_with(&h, ba, &format!("/api/entries?from={today}&to={today}"))
        .await
        .body
        .to_string();
    assert!(
        body.contains("alpha-secret") && !body.contains("bravo"),
        "{body}"
    );
    assert_eq!(
        put_entry(&h, ba, &today, "alpha-by-key").await,
        StatusCode::OK
    );
    assert_eq!(
        get_with(&h, cb, &format!("/api/entries/{today}"))
            .await
            .body["journal"],
        "bravo-secret"
    );
    // API keys can't manage keys at all, let alone B's.
    assert_eq!(
        get_with(&h, ba, "/api/keys").await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_with(&h, ba, "/api/export").await.status,
        StatusCode::FORBIDDEN
    );

    // MCP with A's key: every read tool sees only A.
    for (tool, args) in [
        ("get_context", json!({})),
        ("list_entries", json!({ "from": today, "to": today })),
        ("get_entry", json!({ "date": today })),
        ("mood_summary", json!({ "period": "week" })),
    ] {
        let out = mcp(&h, &ka, tool, args).await;
        assert!(!out.contains("bravo"), "{tool} leaked: {out}");
    }
    assert!(
        mcp(&h, &ka, "get_entry", json!({ "date": today }))
            .await
            .contains("alpha-by-key")
    );

    // MCP writes land in A's diary only.
    mcp(
        &h,
        &ka,
        "log_entry",
        json!({ "date": "2026-10-10", "mood": 4, "journal": "alpha-mcp" }),
    )
    .await;
    mcp(
        &h,
        &ka,
        "add_journal_note",
        json!({ "date": today, "note": "alpha-note" }),
    )
    .await;
    assert_eq!(
        get_with(&h, cb, "/api/entries/2026-10-10").await.status,
        StatusCode::NOT_FOUND
    );
    let b_today = get_with(&h, cb, &format!("/api/entries/{today}"))
        .await
        .body
        .to_string();
    assert!(!b_today.contains("alpha"), "{b_today}");
    assert!(
        mcp(
            &h,
            &kb,
            "list_entries",
            json!({ "from": "2026-01-01", "to": today })
        )
        .await
        .contains("bravo-secret")
    );
    assert!(
        !mcp(
            &h,
            &kb,
            "list_entries",
            json!({ "from": "2026-01-01", "to": today })
        )
        .await
        .contains("alpha")
    );
}

// ---------------------------------------------------------------------------
// Caching
// ---------------------------------------------------------------------------

#[tokio::test]
async fn browsers_revalidate_the_app_and_never_store_the_api() {
    let mut h = harness().await;
    let dir = std::env::temp_dir().join(format!("tidemark-static-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(dir.join("assets")).unwrap();
    let _cleanup = TempDir(dir.clone());
    std::fs::write(dir.join("index.html"), "<!doctype html>").unwrap();
    std::fs::write(dir.join("assets/index-abc123.js"), "1").unwrap();
    let mut cfg = (*h.state.config).clone();
    cfg.static_dir = dir;
    h.state.config = Arc::new(cfg);

    let cache = |r: &Reply| {
        r.headers
            .get(header::CACHE_CONTROL)
            .map(|v| v.to_str().unwrap().to_string())
    };
    for path in ["/", "/settings", "/entry/2026-12-05"] {
        let r = h.get(path, None).await;
        assert_eq!(r.status, StatusCode::OK, "{path}");
        assert_eq!(cache(&r).as_deref(), Some("no-cache"), "{path}");
    }
    let r = h.get("/assets/index-abc123.js", None).await;
    assert_eq!(
        cache(&r).as_deref(),
        Some("public, max-age=31536000, immutable")
    );
    // A missing asset (an old build's) is a 404, never index.html kept a year.
    let r = h.get("/assets/index-old.js", None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(cache(&r).as_deref(), Some("no-cache"));
    for path in ["/api/auth/status", "/api/nope"] {
        let r = h.get(path, None).await;
        assert_eq!(cache(&r).as_deref(), Some("no-store"), "{path}");
    }
}

// ---------------------------------------------------------------------------
// The provider and its ID tokens, through the whole flow
// ---------------------------------------------------------------------------

/// A sign-in round trip with an identity nobody linked: `not_linked` means the
/// ID token passed every check, `failed` that it didn't.
async fn sign_in_outcome(h: &Harness) -> String {
    let r = h
        .round_trip(json!({ "mode": "login" }), None, "alice")
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(session_cookie(&r).is_none());
    r.location()
        .strip_prefix("/?sso_error=")
        .unwrap_or(r.location())
        .to_string()
}

#[tokio::test]
async fn bad_id_tokens_are_rejected() {
    let h = harness().await;
    assert_eq!(sign_in_outcome(&h).await, "not_linked");
    let now = db::now();
    let cases: [(&str, &str, Value); 13] = [
        ("wrong audience", "aud", json!("another-client")),
        ("another audience too", "aud", json!([CLIENT_ID, "other"])),
        ("wrong issuer", "iss", json!("https://evil.test")),
        ("expired", "exp", json!(now - 60)),
        ("no exp", "exp", Value::Null),
        ("not valid yet", "nbf", json!(now + 3600)),
        ("issued in the future", "iat", json!(now + 3600)),
        ("no iat", "iat", Value::Null),
        ("wrong nonce", "nonce", json!("not-the-one-sent")),
        ("no nonce", "nonce", Value::Null),
        ("no sub", "sub", Value::Null),
        ("empty sub", "sub", json!("")),
        ("wrong at_hash", "at_hash", json!("AAAAAAAAAAAAAAAAAAAAAA")),
    ];
    for (case, claim, value) in cases {
        {
            let mut st = h.mock.st();
            st.overrides.clear();
            st.overrides.insert(claim.into(), value);
        }
        assert_eq!(sign_in_outcome(&h).await, "failed", "{case}");
    }
    h.mock.st().overrides.clear();
    assert_eq!(sign_in_outcome(&h).await, "not_linked");
    assert_eq!(h.state.db.count_users().await.unwrap(), 0);
}

#[tokio::test]
async fn tokens_signed_with_another_key_are_rejected() {
    let h = harness().await;
    assert_eq!(sign_in_outcome(&h).await, "not_linked");
    // Another key under the published key's ID: the keys are fetched again
    // (they may have been rotated), still don't verify it, and it fails.
    let jwks = h.mock.st().jwks_requests;
    h.mock.st().forged_by = Some(TestKey::ed25519());
    assert_eq!(sign_in_outcome(&h).await, "failed");
    assert_eq!(h.mock.st().jwks_requests, jwks + 1);
    // An unknown key ID, the same.
    h.mock.st().forged_by = None;
    h.mock.st().token_kid = Some("k9".into());
    assert_eq!(sign_in_outcome(&h).await, "failed");
    assert_eq!(h.mock.st().jwks_requests, jwks + 2);
    h.mock.st().token_kid = None;
    assert_eq!(sign_in_outcome(&h).await, "not_linked");
}

#[tokio::test]
async fn rotated_keys_are_fetched_again() {
    let h = harness().await;
    assert_eq!(sign_in_outcome(&h).await, "not_linked");
    assert_eq!(h.mock.st().jwks_requests, 1);
    // The provider moves to a new key under a new ID, within the time the
    // keys are cached.
    {
        let mut st = h.mock.st();
        st.key = TestKey::ed25519();
        st.kid = "k2".into();
    }
    assert_eq!(sign_in_outcome(&h).await, "not_linked");
    assert_eq!(h.mock.st().jwks_requests, 2);
    // And then they're cached again.
    assert_eq!(sign_in_outcome(&h).await, "not_linked");
    assert_eq!(h.mock.st().jwks_requests, 2);
}

#[tokio::test]
async fn ecdsa_and_rsa_providers_work() {
    for key in [TestKey::p256(), TestKey::rsa()] {
        let h = harness().await;
        let alg = key.alg();
        h.mock.st().key = key;
        assert_eq!(sign_in_outcome(&h).await, "not_linked", "{alg}");
    }
}

#[tokio::test]
async fn unannounced_algorithms_are_rejected() {
    let h = harness().await;
    {
        let mut st = h.mock.st();
        st.key = TestKey::p256();
        st.algorithms = vec!["EdDSA".into(), "RS256".into()];
    }
    assert_eq!(sign_in_outcome(&h).await, "failed");
    // `none`, whatever the provider says.
    let h = harness().await;
    {
        let mut st = h.mock.st();
        st.algorithms = vec!["none".into(), "EdDSA".into()];
        st.unsigned = true;
    }
    assert_eq!(sign_in_outcome(&h).await, "failed");
}

#[tokio::test]
async fn a_provider_that_only_takes_client_secret_post_works() {
    let h = harness().await;
    h.mock.st().auth_methods = vec!["client_secret_post".into()];
    assert_eq!(sign_in_outcome(&h).await, "not_linked");
}

/// The token endpoint refuses: an unknown code, the wrong PKCE verifier, or an error.
#[tokio::test]
async fn token_endpoint_refusals() {
    let h = harness().await;
    let (flow, state, nonce, challenge) = h.start(json!({ "mode": "login" }), None).await;
    let grant = Grant {
        sub: "alice".into(),
        nonce,
        challenge,
        email: "a@example.com".into(),
        ..Default::default()
    };
    h.mock.grant("issued", grant.clone()).await;
    let r = h.callback(&flow, "never-issued", &state).await;
    assert_eq!(r.location(), "/?sso_error=failed", "unknown code");

    // The verifier Tidemark sends must match the challenge it sent.
    let (flow, state, nonce, _) = h.start(json!({ "mode": "login" }), None).await;
    h.mock
        .grant(
            "c2",
            Grant {
                nonce,
                challenge: b64(Sha256::digest("another verifier")),
                ..grant.clone()
            },
        )
        .await;
    let r = h.callback(&flow, "c2", &state).await;
    assert_eq!(r.location(), "/?sso_error=failed", "wrong verifier");

    h.mock.st().token_status = Some(StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(sign_in_outcome(&h).await, "failed", "server error");
    assert_eq!(h.mock.st().token_requests, 3);
}

#[tokio::test]
async fn a_discovery_document_for_another_issuer_is_refused() {
    let h = harness().await;
    h.mock.st().discovery_issuer = Some("https://evil.test".into());
    let r = h
        .post("/api/auth/oidc/start", json!({ "mode": "login" }), None)
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.set_cookie(oidc::FLOW_COOKIE).is_none());
    assert_eq!(h.mock.st().jwks_requests, 0);
}

#[tokio::test]
async fn an_unreachable_provider_is_reported() {
    // Port 9 on loopback: nothing listens there.
    let h = harness_custom(None, true, |o| o.issuer = "http://127.0.0.1:9".into()).await;
    let r = h
        .post("/api/auth/oidc/start", json!({ "mode": "login" }), None)
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(
        r.body["error"]
            .as_str()
            .is_some_and(|e| e.contains("isn't reachable")),
        "{:?}",
        r.body
    );
    assert!(r.set_cookie(oidc::FLOW_COOKIE).is_none());
}

#[tokio::test]
async fn discovery_is_cached() {
    let h = harness().await;
    for _ in 0..3 {
        assert_eq!(sign_in_outcome(&h).await, "not_linked");
    }
    assert_eq!(h.mock.st().discovery_requests, 1);
}
