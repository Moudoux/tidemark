//! `GET /api/attention`: what the signed-in user should do in Tidemark, for a
//! banner on another site (the landing page in `TIDEMARK_ATTENTION_ORIGIN`).
//!
//! That page signs in with the same OpenID provider as a public client and
//! sends an RFC 9068 access token for the API `TIDEMARK_ATTENTION_AUDIENCE`
//! with the scope `attention.read`. Only that token counts here: sessions and
//! API keys don't, and the route sits outside the API key check and its
//! throttle (`main.rs`). Elsewhere the token is no API key (those start with
//! `tdm_`), so every other route refuses it.
//!
//! Reading the answer changes nothing: no session, identity or key is touched,
//! nobody is created, and the token is never logged.

use axum::{
    Json,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};

use crate::{
    AppState,
    error::{AppError, AppResult},
    oidc::AccessRefused,
    vault::{self, VaultState},
};

/// The permission the access token must carry.
pub const SCOPE: &str = "attention.read";

/// `GET /api/attention`.
pub async fn get(State(state): State<AppState>, headers: HeaderMap) -> AppResult<Json<Value>> {
    let (Some(cfg), Some(provider)) = (&state.config.attention, state.oidc.as_deref()) else {
        return Err(AppError::NotFound);
    };
    let token = bearer(&headers).ok_or(AppError::Unauthorized)?;
    let sub = match provider
        .access_token_subject(token, &cfg.audience, SCOPE)
        .await
    {
        Ok(sub) => sub,
        Err(AccessRefused::Invalid(e)) => {
            tracing::debug!("attention: access token refused: {e:#}");
            return Err(AppError::Unauthorized);
        }
        Err(AccessRefused::Unavailable(e)) => {
            tracing::warn!("attention: the provider's keys can't be fetched: {e:#}");
            return Err(AppError::Unavailable(format!(
                "{} isn't reachable right now.",
                provider.name()
            )));
        }
    };
    // Matched on (issuer, sub), like signing in. Not linked: nothing to do.
    let Some(identity) = state.db.find_oidc_identity(provider.issuer(), &sub).await? else {
        return Ok(Json(json!({ "actions": [] })));
    };
    let actions = match vault::vault_state(&state, &identity.user_id).await? {
        VaultState::Locked => vec![json!({
            "id": "vault_locked",
            "title": "Unlock your diary",
            "detail": "Entries can't be read or saved until you do",
            "path": "/",
        })],
        VaultState::Unlocked | VaultState::Setup => vec![],
    };
    Ok(Json(json!({ "actions": actions })))
}

/// `OPTIONS /api/attention`: the browser's preflight, which carries no token.
pub async fn preflight(State(state): State<AppState>) -> Response {
    if state.config.attention.is_none() {
        return AppError::NotFound.into_response();
    }
    (
        StatusCode::NO_CONTENT,
        [
            (header::ACCESS_CONTROL_ALLOW_METHODS, "GET"),
            (header::ACCESS_CONTROL_ALLOW_HEADERS, "authorization"),
        ],
    )
        .into_response()
}

/// On every answer of this route, errors included: CORS for the configured
/// origin only (never `*`, never credentials), `Vary: Origin`, and `no-store`.
pub async fn headers(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let origin = req.headers().get(header::ORIGIN).cloned();
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.append(header::VARY, HeaderValue::from_static("Origin"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let (Some(cfg), Some(origin)) = (&state.config.attention, origin)
        && origin.as_bytes() == cfg.origin.as_bytes()
    {
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
    }
    resp
}

/// The token of `Authorization: Bearer <token>` (the scheme in any case).
fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

#[cfg(test)]
#[path = "attention_tests.rs"]
mod tests;
