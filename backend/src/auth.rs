//! Passkey authentication, sessions, one-time sign-in links and API-key bearer auth.
//! Single sign-on (OpenID Connect) lives in `oidc.rs` and ends in the same sessions.

use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Json,
    extract::{FromRequestParts, Path, State},
    http::{HeaderMap, Method, header, request::Parts},
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use uuid::Uuid;
use webauthn_rs::prelude::*;

use crate::{
    AppState,
    crypto::{self, ct_eq, sha256_hex},
    db::{self, User},
    error::{AppError, AppResult},
};

pub const SESSION_COOKIE: &str = "tidemark_session";
const CEREMONY_TTL: Duration = Duration::from_secs(300);
pub const API_KEY_PREFIX: &str = "tdm_";

// ---------------------------------------------------------------------------
// In-memory ceremony state (challenges must stay server-side)
// ---------------------------------------------------------------------------

pub enum Ceremony {
    Register {
        user: User,
        new_user: bool,
        state: PasskeyRegistration,
    },
    Login(DiscoverableAuthentication),
    /// Enrolling or unlocking with a passkey's PRF output (see `vault.rs`).
    Vault {
        user_id: String,
        purpose: crate::vault::PasskeyPurpose,
        state: PasskeyAuthentication,
    },
}

#[derive(Clone, Default)]
pub struct Ceremonies(Arc<Mutex<HashMap<String, (Instant, Ceremony)>>>);

impl Ceremonies {
    pub(crate) async fn put(&self, c: Ceremony) -> String {
        let id = crypto::random_token(24);
        let mut map = self.0.lock().await;
        map.retain(|_, (t, _)| t.elapsed() < CEREMONY_TTL);
        // Bound memory against challenge spam.
        if map.len() > 1000 {
            map.clear();
        }
        map.insert(id.clone(), (Instant::now(), c));
        id
    }

    pub(crate) async fn take(&self, id: &str) -> Option<Ceremony> {
        let mut map = self.0.lock().await;
        match map.remove(id) {
            Some((t, c)) if t.elapsed() < CEREMONY_TTL => Some(c),
            _ => None,
        }
    }
}

pub fn build_webauthn(cfg: &crate::config::Config) -> anyhow::Result<Webauthn> {
    let mut b = WebauthnBuilder::new(&cfg.rp_id, &cfg.rp_origin)?.rp_name(&cfg.rp_name);
    for o in &cfg.extra_origins {
        b = b.append_allowed_origin(o);
    }
    Ok(b.build()?)
}

// ---------------------------------------------------------------------------
// Authenticated caller extractor
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Via {
    Session,
    ApiKey { scope: Scope, key_id: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Read,
    ReadWrite,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Read => "read",
            Scope::ReadWrite => "readwrite",
        }
    }
    fn parse(s: &str) -> Scope {
        if s == "readwrite" {
            Scope::ReadWrite
        } else {
            Scope::Read
        }
    }
}

#[derive(Clone, Debug)]
pub struct AuthUser {
    pub user_id: String,
    pub via: Via,
}

impl AuthUser {
    /// Account management (passkeys, API keys, export) requires a real login.
    pub fn require_session(&self) -> AppResult<()> {
        match self.via {
            Via::Session => Ok(()),
            _ => Err(AppError::Forbidden(
                "This action requires signing in (passkey or single sign-on), not an API key."
                    .into(),
            )),
        }
    }

    pub fn require_write(&self) -> AppResult<()> {
        match &self.via {
            Via::ApiKey {
                scope: Scope::Read, ..
            } => Err(AppError::Forbidden("This API key is read-only.".into())),
            _ => Ok(()),
        }
    }

    pub fn can_write(&self) -> bool {
        self.require_write().is_ok()
    }
}

async fn auth_from_bearer(state: &AppState, token: &str) -> AppResult<AuthUser> {
    if !token.starts_with(API_KEY_PREFIX) {
        return Err(AppError::Unauthorized);
    }
    let key = state
        .db
        .find_api_key(&sha256_hex(token))
        .await?
        .ok_or(AppError::Unauthorized)?;
    // Don't write on every request: only refresh "last used" once a minute.
    if key.last_used_at.is_none_or(|t| db::now() - t > 60) {
        state.db.touch_api_key(&key.id).await?;
    }
    Ok(AuthUser {
        user_id: key.user_id,
        via: Via::ApiKey {
            scope: Scope::parse(&key.scope),
            key_id: key.id,
        },
    })
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if let Some(h) = parts.headers.get(header::AUTHORIZATION) {
            let h = h.to_str().map_err(|_| AppError::Unauthorized)?;
            let token = h
                .strip_prefix("Bearer ")
                .or_else(|| h.strip_prefix("bearer "))
                .ok_or(AppError::Unauthorized)?;
            return auth_from_bearer(state, token.trim()).await;
        }

        let jar = CookieJar::from_headers(&parts.headers);
        let token = jar
            .get(SESSION_COOKIE)
            .ok_or(AppError::Unauthorized)?
            .value()
            .to_string();

        // CSRF defence in depth (cookie is already SameSite=Strict): state-changing
        // requests authenticated by cookie must come from our own origin.
        if parts.method != Method::GET && parts.method != Method::HEAD {
            check_origin(parts, state)?;
        }

        let user_id = state
            .db
            .session_user(&sha256_hex(&token))
            .await?
            .ok_or(AppError::Unauthorized)?;
        Ok(AuthUser {
            user_id,
            via: Via::Session,
        })
    }
}

fn check_origin(parts: &Parts, state: &AppState) -> AppResult<()> {
    check_origin_headers(&parts.headers, state)
}

/// State-changing requests from a browser must come from our own origin.
pub(crate) fn check_origin_headers(headers: &HeaderMap, state: &AppState) -> AppResult<()> {
    let Some(origin) = headers.get(header::ORIGIN) else {
        return Ok(()); // non-browser clients / same-origin GET-like navigations
    };
    let origin = origin.to_str().unwrap_or_default();
    if state.config.allowed_origins().iter().any(|o| o == origin) {
        Ok(())
    } else {
        Err(AppError::Forbidden("Cross-origin request rejected.".into()))
    }
}

/// Optional variant used by `/api/auth/status`.
pub struct MaybeAuth(pub Option<AuthUser>);

impl FromRequestParts<AppState> for MaybeAuth {
    type Rejection = AppError;
    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        match AuthUser::from_request_parts(parts, state).await {
            Ok(u) => Ok(MaybeAuth(Some(u))),
            Err(AppError::Unauthorized) => Ok(MaybeAuth(None)),
            Err(e) => Err(e),
        }
    }
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

pub(crate) async fn start_session(
    state: &AppState,
    jar: CookieJar,
    user_id: &str,
) -> AppResult<CookieJar> {
    let token = crypto::random_token(32);
    let max_age = state.config.session_days * 86_400;
    state
        .db
        .create_session(&sha256_hex(&token), user_id, db::now() + max_age)
        .await?;
    let cookie = Cookie::build((SESSION_COOKIE, token))
        .path("/")
        .http_only(true)
        .secure(state.config.cookie_secure)
        .same_site(SameSite::Strict)
        .max_age(time_duration(max_age))
        .build();
    Ok(jar.add(cookie))
}

fn time_duration(secs: i64) -> time::Duration {
    time::Duration::seconds(secs)
}

pub async fn logout(
    State(state): State<AppState>,
    jar: CookieJar,
) -> AppResult<(CookieJar, Json<Value>)> {
    if let Some(c) = jar.get(SESSION_COOKIE) {
        state.db.delete_session(&sha256_hex(c.value())).await?;
    }
    let jar = jar.remove(Cookie::build(SESSION_COOKIE).path("/").build());
    Ok((jar, Json(json!({ "ok": true }))))
}

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub struct Status {
    setup_required: bool,
    setup_token_required: bool,
    /// Whether the login page offers passkeys.
    passkey_login: bool,
    /// `{ provider_name }` when single sign-on is configured.
    sso: Option<Value>,
    authenticated: bool,
    user: Option<User>,
    /// Whether the signed-in user's diary is unlocked (see `vault.rs`).
    vault: Option<crate::vault::VaultState>,
}

pub async fn status(
    State(state): State<AppState>,
    MaybeAuth(auth): MaybeAuth,
) -> AppResult<Json<Status>> {
    let users = state.db.count_users().await?;
    let user = match &auth {
        Some(a) if a.via == Via::Session => state.db.get_user(&a.user_id).await?,
        _ => None,
    };
    let vault = match &user {
        Some(u) => Some(crate::vault::vault_state(&state, &u.id).await?),
        None => None,
    };
    Ok(Json(Status {
        vault,
        setup_required: users == 0,
        setup_token_required: users == 0 && state.config.setup_token.is_some(),
        passkey_login: state.config.passkey_login,
        sso: crate::oidc::public_info(&state),
        authenticated: user.is_some(),
        user,
    }))
}

#[derive(Deserialize)]
pub struct ProfileUpdate {
    display_name: String,
}

pub async fn update_profile(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<ProfileUpdate>,
) -> AppResult<Json<User>> {
    auth.require_session()?;
    let name = clean_name(&body.display_name, 64)?;
    state.db.set_display_name(&auth.user_id, &name).await?;
    let user = state
        .db
        .get_user(&auth.user_id)
        .await?
        .ok_or(AppError::NotFound)?;
    Ok(Json(user))
}

pub(crate) fn clean_name(s: &str, max: usize) -> AppResult<String> {
    let s = s.trim();
    if s.is_empty() || s.chars().count() > max {
        return Err(AppError::BadRequest(format!(
            "Name must be 1–{max} characters."
        )));
    }
    Ok(s.to_string())
}

/// First-run setup is gated by `TIDEMARK_SETUP_TOKEN`, if set.
pub(crate) fn check_setup_token(state: &AppState, given: Option<&str>) -> AppResult<()> {
    if let Some(expected) = &state.config.setup_token {
        let given = given.unwrap_or_default();
        if !ct_eq(given.trim().as_bytes(), expected.as_bytes()) {
            return Err(AppError::Forbidden("That setup token isn't right.".into()));
        }
    }
    Ok(())
}

/// The ways a user can currently sign in, to refuse changes that would lock them out.
pub(crate) struct SignInMethods {
    pub passkeys: usize,
    pub sso: usize,
}

impl SignInMethods {
    pub fn total(&self) -> usize {
        self.passkeys + self.sso
    }
}

pub(crate) async fn sign_in_methods(state: &AppState, user_id: &str) -> AppResult<SignInMethods> {
    let passkeys = if state.config.passkey_login {
        state.db.list_passkeys(user_id).await?.len()
    } else {
        0
    };
    let sso = match state.oidc.as_deref() {
        Some(p) => state
            .db
            .list_oidc_identities(user_id)
            .await?
            .iter()
            .filter(|r| r.issuer == p.issuer())
            .count(),
        None => 0,
    };
    Ok(SignInMethods { passkeys, sso })
}

fn require_passkey_login(state: &AppState) -> AppResult<()> {
    if state.config.passkey_login {
        Ok(())
    } else {
        Err(AppError::Forbidden(
            "Passkey sign-in is turned off on this server.".into(),
        ))
    }
}

// ---------------------------------------------------------------------------
// Registration
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct RegisterStart {
    username: Option<String>,
    display_name: Option<String>,
    setup_token: Option<String>,
}

pub async fn register_start(
    State(state): State<AppState>,
    MaybeAuth(auth): MaybeAuth,
    Json(body): Json<RegisterStart>,
) -> AppResult<Json<Value>> {
    let (user, new_user) = match auth {
        // Logged in: add another passkey to the current account.
        Some(a) => {
            a.require_session()?;
            (
                state
                    .db
                    .get_user(&a.user_id)
                    .await?
                    .ok_or(AppError::Unauthorized)?,
                false,
            )
        }
        // First run: create the owner account.
        None => {
            if state.db.count_users().await? > 0 {
                return Err(AppError::Forbidden(
                    "Registration is closed. Sign in to add another passkey.".into(),
                ));
            }
            if !state.config.passkey_login {
                return Err(AppError::Forbidden(
                    "Passkey sign-in is turned off. Set up with single sign-on instead.".into(),
                ));
            }
            check_setup_token(&state, body.setup_token.as_deref())?;
            let username = clean_name(body.username.as_deref().unwrap_or("me"), 64)?;
            let display_name = match body.display_name.as_deref() {
                Some(d) if !d.trim().is_empty() => clean_name(d, 64)?,
                _ => username.clone(),
            };
            (
                User {
                    id: Uuid::new_v4().to_string(),
                    username,
                    display_name,
                },
                true,
            )
        }
    };

    let existing: Vec<CredentialID> = if new_user {
        vec![]
    } else {
        decrypt_user_passkeys(&state, &user.id)
            .await?
            .into_iter()
            .map(|(_, pk)| pk.cred_id().clone())
            .collect()
    };

    let user_uuid = Uuid::parse_str(&user.id).map_err(|e| AppError::Internal(e.into()))?;
    let (ccr, reg_state) = state
        .webauthn
        .start_passkey_registration(
            user_uuid,
            &user.username,
            &user.display_name,
            Some(existing),
        )
        .map_err(|e| AppError::Internal(anyhow::anyhow!("webauthn: {e}")))?;

    // We log in with discoverable credentials (no username prompt), so ask the
    // authenticator to store a resident key. This only changes the request sent
    // to the browser; verification is unaffected.
    let mut options = serde_json::to_value(&ccr)?;
    if let Some(sel) = options.pointer_mut("/publicKey/authenticatorSelection") {
        sel["residentKey"] = json!("required");
        sel["requireResidentKey"] = json!(true);
    }
    // Ask for the PRF extension: security keys only enable hmac-secret on a
    // credential when asked at creation, and the vault needs it to unlock.
    options["publicKey"]["extensions"]["prf"] = json!({});

    let challenge_id = state
        .ceremonies
        .put(Ceremony::Register {
            user,
            new_user,
            state: reg_state,
        })
        .await;
    Ok(Json(
        json!({ "challenge_id": challenge_id, "options": options }),
    ))
}

#[derive(Deserialize)]
pub struct RegisterFinish {
    challenge_id: String,
    credential: RegisterPublicKeyCredential,
    name: Option<String>,
}

pub async fn register_finish(
    State(state): State<AppState>,
    MaybeAuth(auth): MaybeAuth,
    jar: CookieJar,
    Json(body): Json<RegisterFinish>,
) -> AppResult<(CookieJar, Json<Value>)> {
    let Some(Ceremony::Register {
        user,
        new_user,
        state: reg_state,
    }) = state.ceremonies.take(&body.challenge_id).await
    else {
        return Err(AppError::BadRequest(
            "That request expired. Please try again.".into(),
        ));
    };

    // Adding a passkey to an existing account: only that account's own session may finish it.
    if !new_user && auth.as_ref().map(|a| (&a.user_id, &a.via)) != Some((&user.id, &Via::Session)) {
        return Err(AppError::Unauthorized);
    }

    let passkey = state
        .webauthn
        .finish_passkey_registration(&body.credential, &reg_state)
        .map_err(|e| AppError::BadRequest(format!("Passkey registration failed: {e}")))?;

    let cred_id = b64(passkey.cred_id().as_ref());
    if state.db.get_passkey(&cred_id).await?.is_some() {
        return Err(AppError::Conflict(
            "This passkey is already registered.".into(),
        ));
    }

    if new_user {
        // Re-check to avoid a race between two first-run registrations.
        if state.db.count_users().await? > 0 {
            return Err(AppError::Forbidden("Registration is closed.".into()));
        }
        state
            .db
            .create_user(&user.id, &user.username, &user.display_name)
            .await?;
    }

    let name = match body.name.as_deref() {
        Some(n) if !n.trim().is_empty() => clean_name(n, 64)?,
        _ => "Passkey".to_string(),
    };
    let sealed = state
        .cipher
        .encrypt_json(&passkey_aad(&cred_id), &passkey)?;
    state
        .db
        .insert_passkey(&cred_id, &user.id, &name, sealed)
        .await?;
    tracing::info!(user = %user.id, "registered passkey");

    let jar = if new_user {
        start_session(&state, jar, &user.id).await?
    } else {
        jar
    };
    Ok((
        jar,
        Json(json!({ "ok": true, "user": user, "passkey_id": cred_id })),
    ))
}

// ---------------------------------------------------------------------------
// Login (discoverable credentials: no username needed)
// ---------------------------------------------------------------------------

pub async fn login_start(State(state): State<AppState>) -> AppResult<Json<Value>> {
    require_passkey_login(&state)?;
    let (mut rcr, auth_state) = state
        .webauthn
        .start_discoverable_authentication()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("webauthn: {e}")))?;
    // We trigger the ceremony from an explicit button press, not autofill.
    rcr.mediation = None;
    let challenge_id = state.ceremonies.put(Ceremony::Login(auth_state)).await;
    Ok(Json(
        json!({ "challenge_id": challenge_id, "options": rcr }),
    ))
}

#[derive(Deserialize)]
pub struct LoginFinish {
    challenge_id: String,
    credential: PublicKeyCredential,
}

pub async fn login_finish(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<LoginFinish>,
) -> AppResult<(CookieJar, Json<Value>)> {
    require_passkey_login(&state)?;
    let Some(Ceremony::Login(auth_state)) = state.ceremonies.take(&body.challenge_id).await else {
        return Err(AppError::BadRequest(
            "That request expired. Please try again.".into(),
        ));
    };
    let denied = || AppError::BadRequest("We couldn't verify that passkey.".into());

    let (user_uuid, cred_id_bytes) = state
        .webauthn
        .identify_discoverable_authentication(&body.credential)
        .map_err(|_| denied())?;
    let cred_id = b64(cred_id_bytes);

    let row = state.db.get_passkey(&cred_id).await?.ok_or_else(denied)?;
    if row.user_id != user_uuid.to_string() {
        return Err(denied());
    }
    let mut passkey: Passkey = state
        .cipher
        .decrypt_json(&passkey_aad(&cred_id), &row.data)?;

    let result = state
        .webauthn
        .finish_discoverable_authentication_v2(&body.credential, auth_state, &passkey)
        .map_err(|e| {
            tracing::warn!("passkey authentication failed: {e}");
            denied()
        })?;

    save_passkey_use(&state, &cred_id, &mut passkey, &result).await?;

    let jar = start_session(&state, jar, &row.user_id).await?;
    let user = state.db.get_user(&row.user_id).await?;
    Ok((jar, Json(json!({ "ok": true, "user": user }))))
}

// ---------------------------------------------------------------------------
// Passkey management
// ---------------------------------------------------------------------------

/// Store the passkey's new counter/backup state after a successful assertion.
async fn save_passkey_use(
    state: &AppState,
    cred_id: &str,
    passkey: &mut Passkey,
    result: &AuthenticationResult,
) -> AppResult<()> {
    let updated = match passkey.update_credential(result) {
        Some(true) => Some(state.cipher.encrypt_json(&passkey_aad(cred_id), passkey)?),
        _ => None,
    };
    state.db.update_passkey_data(cred_id, updated).await?;
    Ok(())
}

/// `save_passkey_use` for a ceremony that didn't load the passkey itself.
pub(crate) async fn record_passkey_use(
    state: &AppState,
    cred_id: &str,
    result: &AuthenticationResult,
) -> AppResult<()> {
    let row = state
        .db
        .get_passkey(cred_id)
        .await?
        .ok_or(AppError::NotFound)?;
    let mut passkey: Passkey = state
        .cipher
        .decrypt_json(&passkey_aad(cred_id), &row.data)?;
    save_passkey_use(state, cred_id, &mut passkey, result).await
}

fn passkey_aad(cred_id: &str) -> String {
    format!("passkey:{cred_id}")
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub(crate) async fn decrypt_user_passkeys(
    state: &AppState,
    user_id: &str,
) -> AppResult<Vec<(db::PasskeyRow, Passkey)>> {
    let rows = state.db.list_passkeys(user_id).await?;
    rows.into_iter()
        .map(|r| {
            let pk = state.cipher.decrypt_json(&passkey_aad(&r.id), &r.data)?;
            Ok((r, pk))
        })
        .collect()
}

pub async fn list_passkeys(
    State(state): State<AppState>,
    auth: AuthUser,
) -> AppResult<Json<Value>> {
    auth.require_session()?;
    let rows = state.db.list_passkeys(&auth.user_id).await?;
    let list: Vec<Value> = rows
        .into_iter()
        .map(|r| json!({ "id": r.id, "name": r.name, "created_at": r.created_at, "last_used_at": r.last_used_at }))
        .collect();
    Ok(Json(json!(list)))
}

#[derive(Deserialize)]
pub struct Rename {
    name: String,
}

pub async fn rename_passkey(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    Json(body): Json<Rename>,
) -> AppResult<Json<Value>> {
    auth.require_session()?;
    let name = clean_name(&body.name, 64)?;
    if !state.db.rename_passkey(&auth.user_id, &id, &name).await? {
        return Err(AppError::NotFound);
    }
    Ok(Json(json!({ "ok": true })))
}

pub async fn delete_passkey(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    auth.require_session()?;
    // Ownership first: another account's passkey is simply "not found".
    if !state
        .db
        .list_passkeys(&auth.user_id)
        .await?
        .iter()
        .any(|p| p.id == id)
    {
        return Err(AppError::NotFound);
    }
    let methods = sign_in_methods(&state, &auth.user_id).await?;
    // Removing a passkey only costs a sign-in method while passkey sign-in is on.
    let after = methods.total() - methods.passkeys.min(1);
    if after == 0 {
        return Err(AppError::BadRequest(
            "You can't remove your only way to sign in — you'd be locked out.".into(),
        ));
    }
    crate::vault::check_passkey_removal(&state, &auth.user_id, &id).await?;
    if !state.db.delete_passkey(&auth.user_id, &id).await? {
        return Err(AppError::NotFound);
    }
    Ok(Json(json!({ "ok": true })))
}

// ---------------------------------------------------------------------------
// API keys
// ---------------------------------------------------------------------------

pub async fn list_api_keys(
    State(state): State<AppState>,
    auth: AuthUser,
) -> AppResult<Json<Vec<db::ApiKeyRow>>> {
    auth.require_session()?;
    Ok(Json(state.db.list_api_keys(&auth.user_id).await?))
}

#[derive(Deserialize)]
pub struct NewApiKey {
    name: String,
    scope: Scope,
}

pub async fn create_api_key(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<NewApiKey>,
) -> AppResult<Json<Value>> {
    auth.require_session()?;
    let name = clean_name(&body.name, 64)?;
    let secret = format!("{API_KEY_PREFIX}{}", crypto::random_token(32));
    let id = Uuid::new_v4().to_string();
    let prefix: String = secret.chars().take(API_KEY_PREFIX.len() + 6).collect();
    state
        .db
        .insert_api_key(
            &id,
            &auth.user_id,
            &name,
            &prefix,
            &sha256_hex(&secret),
            body.scope.as_str(),
        )
        .await?;
    // The full key is returned exactly once, to the signed-in browser session.
    Ok(Json(
        json!({ "id": id, "name": name, "scope": body.scope, "prefix": prefix, "key": secret }),
    ))
}

pub async fn delete_api_key(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    auth.require_session()?;
    if !state.db.delete_api_key(&auth.user_id, &id).await? {
        return Err(AppError::NotFound);
    }
    Ok(Json(json!({ "ok": true })))
}

// ---------------------------------------------------------------------------
// One-time sign-in links (`tidemark login-link`): the way back in when the
// identity provider is gone or every passkey is lost.
// ---------------------------------------------------------------------------

const LOGIN_LINK_MINUTES: i64 = 15;

/// The sign-in link is a credential: refuse to print it anywhere but a terminal.
pub fn require_terminal() -> anyhow::Result<()> {
    use std::io::IsTerminal;
    if !std::io::stdout().is_terminal() {
        anyhow::bail!(
            "`tidemark login-link` prints a sign-in link, so it only runs in a terminal \
             (for Docker: docker exec -it <container> /app/tidemark login-link)"
        );
    }
    Ok(())
}

/// `tidemark login-link [username]`: print a one-time sign-in link. The link is
/// a credential, so it only goes to an interactive terminal, never to logs.
pub async fn login_link_command(
    config: &crate::config::Config,
    db: &db::Db,
    username: Option<&str>,
) -> anyhow::Result<()> {
    require_terminal()?;
    let user = match username {
        Some(u) => db.find_user_by_username(u).await?,
        None => db.first_user().await?,
    }
    .ok_or_else(|| anyhow::anyhow!("no such account (has setup been done?)"))?;
    let token = crypto::random_token(32);
    db.insert_login_token(
        &sha256_hex(&token),
        &user.id,
        db::now() + LOGIN_LINK_MINUTES * 60,
    )
    .await?;
    // The token rides in the fragment, so it never reaches proxy or server logs.
    println!(
        "Open this link within {LOGIN_LINK_MINUTES} minutes to sign in as {}. It works once.\n",
        user.username
    );
    println!(
        "  {}/#login={token}\n",
        config.rp_origin.origin().ascii_serialization()
    );
    println!("Then add a passkey or link single sign-on again in Settings.");
    Ok(())
}

#[derive(Deserialize)]
pub struct RedeemLink {
    token: String,
}

/// `POST /api/auth/login-link`: trade a one-time link for a session.
pub async fn redeem_login_link(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
    Json(body): Json<RedeemLink>,
) -> AppResult<(CookieJar, Json<Value>)> {
    check_origin_headers(&headers, &state)?;
    let user_id = state
        .db
        .take_login_token(&sha256_hex(body.token.trim()))
        .await?
        .ok_or_else(|| {
            AppError::BadRequest(
                "That sign-in link has expired or was already used. Create a new one.".into(),
            )
        })?;
    tracing::info!(user = %user_id, "signed in with a one-time link");
    let jar = start_session(&state, jar, &user_id).await?;
    let user = state.db.get_user(&user_id).await?;
    Ok((jar, Json(json!({ "ok": true, "user": user }))))
}
