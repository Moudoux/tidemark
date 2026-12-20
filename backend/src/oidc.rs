//! Single sign-on with any OpenID Connect provider.
//!
//! Authorization code flow with PKCE (S256), `state` and `nonce`, as a
//! confidential client. Endpoints come from `<issuer>/.well-known/openid-configuration`;
//! the ID token's signature (against the provider's JWKS, fetched again when
//! it names a key that isn't known), algorithm, `iss`, `aud`, `exp`, `nbf`,
//! `iat`, `nonce` and `at_hash` are checked in `oidc/client.rs`.
//!
//! An identity is keyed by (issuer, `sub`) and only signs in to the account it
//! was explicitly linked to: from Settings while signed in, or by first-run
//! setup creating the owner. Unlinked identities get an error and no session.
//! Signing in never unlocks anything: entries are sealed with the user's own
//! data key, which only a passkey (PRF), passphrase or recovery code opens
//! (`vault.rs`).

mod client;

pub use client::AccessRefused;

use axum::{
    Json,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Redirect,
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    AppState,
    auth::{self, AuthUser, MaybeAuth},
    config::OidcConfig,
    crypto::{ct_eq, random_token},
    db::{self, NewIdentity, Removal, User},
    error::{AppError, AppResult},
};

/// Carries state, nonce and the PKCE verifier through the round trip to the
/// provider. Sealed with the server key, so the browser can neither read nor
/// forge it. `SameSite=Lax` so it survives the top-level redirect back.
pub const FLOW_COOKIE: &str = "tidemark_oidc";
pub const CALLBACK_PATH: &str = "/api/auth/oidc/callback";
const FLOW_AAD: &str = "oidc-flow:v1";
const FLOW_TTL_SECS: i64 = 600;

// ---------------------------------------------------------------------------
// Talking to the provider
// ---------------------------------------------------------------------------

pub struct Provider {
    cfg: OidcConfig,
    client: client::Client,
}

/// A verified identity from an ID token.
#[derive(Debug)]
pub struct Verified {
    pub issuer: String,
    pub subject: String,
    /// Email or username, for display in Settings only. Never used to match accounts.
    pub label: String,
    pub name: Option<String>,
    pub username: Option<String>,
    pub email: Option<String>,
    /// The `groups` claim (empty if absent).
    pub groups: Vec<String>,
}

impl Provider {
    pub fn new(cfg: &OidcConfig, redirect_url: String) -> anyhow::Result<Self> {
        Ok(Self {
            cfg: cfg.clone(),
            client: client::Client::new(cfg, redirect_url)?,
        })
    }

    pub fn name(&self) -> &str {
        &self.cfg.provider_name
    }

    pub fn issuer(&self) -> &str {
        &self.cfg.issuer
    }

    /// The `sub` of a valid access token for `audience` that grants `scope`
    /// (see [`client::Client::verify_access_token`]).
    pub async fn access_token_subject(
        &self,
        token: &str,
        audience: &str,
        scope: &str,
    ) -> Result<String, AccessRefused> {
        Ok(self
            .client
            .verify_access_token(token, audience, scope)
            .await?
            .sub)
    }

    /// `TIDEMARK_OIDC_ALLOWED_GROUPS`, when set, gates every sign-in.
    fn group_allowed(&self, groups: &[String]) -> bool {
        self.cfg.allowed_groups.is_empty()
            || groups.iter().any(|g| self.cfg.allowed_groups.contains(g))
    }

    /// Build the provider's authorization URL and the secrets to remember.
    async fn begin(&self) -> anyhow::Result<(String, Pending)> {
        let pending = Pending {
            state: random_token(32),
            nonce: random_token(32),
            verifier: random_token(32),
        };
        let url = self
            .client
            .authorize_url(&pending.state, &pending.nonce, &pending.verifier)
            .await?;
        Ok((url, pending))
    }

    /// Exchange the code (with the PKCE verifier) and verify the ID token.
    async fn redeem(
        &self,
        code: String,
        verifier: String,
        nonce: &str,
    ) -> anyhow::Result<Verified> {
        let claims = self.client.exchange(&code, &verifier, nonce).await?;
        let groups = claims.groups();
        let client::Claims {
            iss,
            sub,
            preferred_username: username,
            email,
            name,
            ..
        } = claims;
        Ok(Verified {
            issuer: iss,
            subject: sub,
            label: email
                .clone()
                .or_else(|| username.clone())
                .or_else(|| name.clone())
                .unwrap_or_default(),
            name,
            username,
            email,
            groups,
        })
    }
}

struct Pending {
    state: String,
    nonce: String,
    verifier: String,
}

// ---------------------------------------------------------------------------
// The sealed flow cookie
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum Purpose {
    Login,
    /// Started from a signed-in session: link to this account.
    Link {
        user_id: String,
    },
    /// First run (setup token already checked): create the owner.
    Setup {
        username: Option<String>,
        display_name: Option<String>,
    },
}

#[derive(Serialize, Deserialize)]
struct Flow {
    state: String,
    nonce: String,
    verifier: String,
    purpose: Purpose,
    created_at: i64,
}

fn seal_flow(state: &AppState, flow: &Flow) -> AppResult<String> {
    let sealed = state.cipher.encrypt_json(FLOW_AAD, flow)?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sealed))
}

fn open_flow(state: &AppState, value: &str) -> Option<Flow> {
    let sealed = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(value)
        .ok()?;
    let flow: Flow = state.cipher.decrypt_json(FLOW_AAD, &sealed).ok()?;
    // Don't trust the browser to expire the cookie.
    let age = db::now() - flow.created_at;
    (0..=FLOW_TTL_SECS).contains(&age).then_some(flow)
}

fn flow_cookie(state: &AppState, value: String) -> Cookie<'static> {
    Cookie::build((FLOW_COOKIE, value))
        .path(CALLBACK_PATH)
        .http_only(true)
        .secure(state.config.cookie_secure)
        .same_site(SameSite::Lax)
        .max_age(time::Duration::seconds(FLOW_TTL_SECS))
        .build()
}

pub(crate) fn label_aad(identity_id: &str) -> String {
    format!("oidc:{identity_id}")
}

fn provider(state: &AppState) -> AppResult<&Provider> {
    state.oidc.as_deref().ok_or(AppError::NotFound)
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Login,
    Link,
    Setup,
}

#[derive(Deserialize)]
pub struct StartBody {
    mode: Mode,
    setup_token: Option<String>,
    username: Option<String>,
    display_name: Option<String>,
}

/// `POST /api/auth/oidc/start`: returns the provider URL to navigate to, and
/// sets the flow cookie. A POST (not a link) so it gets the same origin checks
/// as every other state-changing request.
pub async fn start(
    State(state): State<AppState>,
    headers: HeaderMap,
    MaybeAuth(auth): MaybeAuth,
    jar: CookieJar,
    Json(body): Json<StartBody>,
) -> AppResult<(CookieJar, Json<Value>)> {
    let provider = provider(&state)?;
    auth::check_origin_headers(&headers, &state)?;

    let purpose = match body.mode {
        Mode::Login => Purpose::Login,
        Mode::Link => {
            let auth = auth.ok_or(AppError::Unauthorized)?;
            auth.require_session()?;
            Purpose::Link {
                user_id: auth.user_id,
            }
        }
        Mode::Setup => {
            if state.db.count_users().await? > 0 {
                return Err(AppError::Forbidden(
                    "Setup is already done. Sign in instead.".into(),
                ));
            }
            auth::check_setup_token(&state, body.setup_token.as_deref())?;
            Purpose::Setup {
                username: optional_name(body.username.as_deref())?,
                display_name: optional_name(body.display_name.as_deref())?,
            }
        }
    };

    let (url, pending) = provider.begin().await.map_err(|e| {
        tracing::warn!("single sign-on unavailable: {e:#}");
        AppError::BadRequest(format!(
            "{} isn't reachable right now. Please try again later.",
            provider.name()
        ))
    })?;
    let flow = Flow {
        state: pending.state,
        nonce: pending.nonce,
        verifier: pending.verifier,
        purpose,
        created_at: db::now(),
    };
    let jar = jar.add(flow_cookie(&state, seal_flow(&state, &flow)?));
    Ok((jar, Json(json!({ "url": url }))))
}

fn optional_name(s: Option<&str>) -> AppResult<Option<String>> {
    match s {
        Some(s) if !s.trim().is_empty() => Ok(Some(auth::clean_name(s, 64)?)),
        _ => Ok(None),
    }
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

enum Done {
    Session(String),
    Linked,
}

/// `GET /api/auth/oidc/callback`: the provider sends the browser here. It's a
/// top-level GET navigation from another site, so it can't (and doesn't) rely on
/// the `SameSite=Strict` session cookie or an `Origin` header; the sealed flow
/// cookie and `state` tie it to the browser that started the flow.
pub async fn callback(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<CallbackQuery>,
) -> AppResult<(CookieJar, Redirect)> {
    let provider = provider(&state)?;
    let flow = jar
        .get(FLOW_COOKIE)
        .and_then(|c| open_flow(&state, c.value()));
    // Single use, whatever happens next.
    let jar = jar.remove(Cookie::build(FLOW_COOKIE).path(CALLBACK_PATH).build());
    let Some(flow) = flow else {
        return Ok((jar, fail_redirect(None, "expired")));
    };
    let link = matches!(flow.purpose, Purpose::Link { .. });

    match finish(&state, provider, flow, q).await {
        Ok(Done::Session(user_id)) => {
            let jar = auth::start_session(&state, jar, &user_id).await?;
            Ok((jar, Redirect::to("/")))
        }
        Ok(Done::Linked) => Ok((jar, Redirect::to("/settings?sso=linked"))),
        Err(code) => Ok((jar, fail_redirect(Some(link), code))),
    }
}

fn fail_redirect(link: Option<bool>, code: &str) -> Redirect {
    let base = if link == Some(true) { "/settings" } else { "/" };
    Redirect::to(&format!("{base}?sso_error={code}"))
}

fn internal(e: impl std::fmt::Display) -> &'static str {
    tracing::error!("single sign-on: {e}");
    "failed"
}

async fn finish(
    state: &AppState,
    provider: &Provider,
    flow: Flow,
    q: CallbackQuery,
) -> Result<Done, &'static str> {
    if let Some(err) = q.error {
        tracing::warn!(error = %err, description = ?q.error_description, "provider declined sign-in");
        return Err("denied");
    }
    let (Some(code), Some(got_state)) = (q.code, q.state) else {
        return Err("failed");
    };
    if !ct_eq(got_state.as_bytes(), flow.state.as_bytes()) {
        tracing::warn!("single sign-on state mismatch");
        return Err("state");
    }
    let id = provider
        .redeem(code, flow.verifier, &flow.nonce)
        .await
        .map_err(|e| {
            tracing::warn!("single sign-on failed: {e:#}");
            "failed"
        })?;
    // The verifier already checked `iss`; this keeps a misconfiguration from
    // ever mixing identities across issuers.
    if id.issuer != provider.issuer() {
        tracing::warn!(got = %id.issuer, "ID token from an unexpected issuer");
        return Err("failed");
    }
    // Applies to sign-in, linking, setup and auto-registration alike.
    if !provider.group_allowed(&id.groups) {
        tracing::info!(issuer = %id.issuer, "single sign-on refused: not in an allowed group");
        return Err("group");
    }

    let existing = state
        .db
        .find_oidc_identity(&id.issuer, &id.subject)
        .await
        .map_err(internal)?;

    match flow.purpose {
        Purpose::Login => {
            let Some(row) = existing else {
                if provider.cfg.auto_register {
                    return auto_register(state, &id).await;
                }
                tracing::info!(issuer = %id.issuer, "sign-in with an unlinked identity refused");
                return Err("not_linked");
            };
            touch(state, &row.id, &id.label).await?;
            tracing::info!(user = %row.user_id, "signed in with single sign-on");
            Ok(Done::Session(row.user_id))
        }
        Purpose::Link { user_id } => {
            if let Some(row) = existing {
                if row.user_id != user_id {
                    return Err("taken");
                }
                touch(state, &row.id, &id.label).await?;
                return Ok(Done::Linked);
            }
            if state
                .db
                .get_user(&user_id)
                .await
                .map_err(internal)?
                .is_none()
            {
                return Err("expired");
            }
            let mine = state
                .db
                .list_oidc_identities(&user_id)
                .await
                .map_err(internal)?;
            if mine.iter().any(|r| r.issuer == id.issuer) {
                return Err("already");
            }
            let identity_id = Uuid::new_v4().to_string();
            let label = seal_label(state, &identity_id, &id.label)?;
            state
                .db
                .insert_oidc_identity(
                    &user_id,
                    &NewIdentity {
                        id: &identity_id,
                        issuer: &id.issuer,
                        subject: &id.subject,
                        label,
                    },
                )
                .await
                .map_err(internal)?;
            tracing::info!(user = %user_id, "linked single sign-on identity");
            Ok(Done::Linked)
        }
        Purpose::Setup {
            username,
            display_name,
        } => {
            if existing.is_some() || state.db.count_users().await.map_err(internal)? > 0 {
                return Err("closed");
            }
            let username = username
                .or_else(|| id.username.as_deref().and_then(slug))
                .unwrap_or_else(|| "me".into());
            let display_name = display_name
                .or_else(|| id.name.clone())
                .unwrap_or_else(|| username.clone());
            let user = User {
                id: Uuid::new_v4().to_string(),
                username: truncate(&username, 64),
                display_name: truncate(&display_name, 64),
            };
            let identity_id = Uuid::new_v4().to_string();
            let label = seal_label(state, &identity_id, &id.label)?;
            let created = state
                .db
                .create_owner_with_identity(
                    &user,
                    &NewIdentity {
                        id: &identity_id,
                        issuer: &id.issuer,
                        subject: &id.subject,
                        label,
                    },
                )
                .await
                .map_err(internal)?;
            if !created {
                return Err("closed");
            }
            tracing::info!(user = %user.id, "created the owner through single sign-on");
            Ok(Done::Session(user.id))
        }
    }
}

/// `TIDEMARK_OIDC_AUTO_REGISTER`: a new, ordinary account with an empty diary
/// for an identity nobody has linked. Matching stays by (issuer, `sub`): the
/// email or username never selects an existing account. The first account is
/// never made this way; it stays with first-run setup and its setup token.
async fn auto_register(state: &AppState, id: &Verified) -> Result<Done, &'static str> {
    let base = username_base(id);
    let display_name = id
        .name
        .as_deref()
        .map(|n| truncate(n, 64))
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| base.clone());
    let identity_id = Uuid::new_v4().to_string();
    let label = seal_label(state, &identity_id, &id.label)?;
    let user = state
        .db
        .create_member_with_identity(
            &Uuid::new_v4().to_string(),
            &base,
            &display_name,
            &NewIdentity {
                id: &identity_id,
                issuer: &id.issuer,
                subject: &id.subject,
                label,
            },
        )
        .await
        .map_err(internal)?;
    let Some(user) = user else {
        tracing::info!("auto-registration refused: Tidemark isn't set up yet");
        return Err("not_set_up");
    };
    tracing::info!(user = %user.id, username = %user.username, "created an account through single sign-on");
    Ok(Done::Session(user.id))
}

/// `preferred_username`, else the email's local part, else `sub`; lowercased and
/// reduced to `[a-z0-9._-]`, at most 48 characters (room for a `-N` suffix).
fn username_base(id: &Verified) -> String {
    let candidates = [
        id.username.clone(),
        id.email
            .as_deref()
            .and_then(|e| e.split('@').next())
            .map(str::to_string),
        Some(id.subject.clone()),
    ];
    candidates
        .into_iter()
        .flatten()
        .map(|c| clean_username(&c))
        .find(|c| !c.is_empty())
        .unwrap_or_else(|| "user".into())
}

fn clean_username(s: &str) -> String {
    let mapped: String = s
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let mut out = String::new();
    for c in mapped.chars() {
        if c == '-' && (out.is_empty() || out.ends_with('-')) {
            continue;
        }
        out.push(c);
    }
    out.trim_matches(|c| c == '-' || c == '.')
        .chars()
        .take(48)
        .collect::<String>()
        .trim_end_matches(['-', '.'])
        .to_string()
}

fn seal_label(state: &AppState, identity_id: &str, label: &str) -> Result<Vec<u8>, &'static str> {
    state
        .cipher
        .encrypt(&label_aad(identity_id), label.as_bytes())
        .map_err(internal)
}

async fn touch(state: &AppState, identity_id: &str, label: &str) -> Result<(), &'static str> {
    let sealed = seal_label(state, identity_id, label)?;
    state
        .db
        .touch_oidc_identity(identity_id, sealed)
        .await
        .map_err(internal)
}

fn slug(s: &str) -> Option<String> {
    let s: String = s
        .trim()
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join("-");
    (!s.is_empty()).then_some(s)
}

fn truncate(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

/// `GET /api/auth/oidc/identities`: the linked single sign-on identities.
pub async fn list_identities(
    State(state): State<AppState>,
    auth: AuthUser,
) -> AppResult<Json<Value>> {
    auth.require_session()?;
    let current = state.oidc.as_deref().map(Provider::issuer);
    let rows = state.db.list_oidc_identities(&auth.user_id).await?;
    let list: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let label = state
                .cipher
                .decrypt(&label_aad(&r.id), &r.label)
                .ok()
                .and_then(|b| String::from_utf8(b.to_vec()).ok())
                .unwrap_or_default();
            json!({
                "id": r.id,
                "issuer": r.issuer,
                "label": label,
                "active": Some(r.issuer.as_str()) == current,
                "created_at": r.created_at,
                "last_used_at": r.last_used_at,
            })
        })
        .collect();
    Ok(Json(json!(list)))
}

/// `DELETE /api/auth/oidc/identities/{id}`: unlink, unless that would leave no way to sign in.
pub async fn delete_identity(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    auth.require_session()?;
    match state
        .db
        .remove_oidc_identity(&auth.user_id, &id, auth::sign_in_config(&state))
        .await?
    {
        Removal::LastSignIn => Err(AppError::BadRequest(
            "This is your only way to sign in. Add a passkey first (and keep passkey sign-in on), \
             or you'd be locked out."
                .into(),
        )),
        other => {
            auth::removed(other)?;
            Ok(Json(json!({ "ok": true })))
        }
    }
}

/// For `/api/auth/status`.
pub fn public_info(state: &AppState) -> Option<Value> {
    state
        .oidc
        .as_deref()
        .map(|p| json!({ "provider_name": p.name() }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verified(username: Option<&str>, email: Option<&str>, sub: &str) -> Verified {
        Verified {
            issuer: "https://idp".into(),
            subject: sub.into(),
            label: String::new(),
            name: None,
            username: username.map(str::to_string),
            email: email.map(str::to_string),
            groups: vec![],
        }
    }

    #[test]
    fn username_fallbacks_and_cleanup() {
        assert_eq!(
            username_base(&verified(Some("Alex Smith"), Some("x@y"), "s")),
            "alex-smith"
        );
        assert_eq!(
            username_base(&verified(None, Some("Jo.Doe+tag@example.com"), "s")),
            "jo.doe-tag"
        );
        assert_eq!(
            username_base(&verified(Some("  ***  "), None, "3f2a-UUID")),
            "3f2a-uuid"
        );
        assert_eq!(
            username_base(&verified(Some("ünïcode"), None, "!!!")),
            "n-code"
        );
        assert_eq!(username_base(&verified(None, None, "@@@")), "user");
        assert_eq!(clean_username(&"a".repeat(100)).len(), 48);
    }
}
