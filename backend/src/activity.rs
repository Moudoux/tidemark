//! What each API key did: one row per MCP tool call and per REST call made
//! with a key (browser sessions aren't logged).
//!
//! The key, time, tool (for REST, the method and route, such as
//! `GET /api/entries`) and outcome are stored in the clear. The details (the
//! dates or range asked for, the period, how many entries came back, for
//! writes the date and the names of the fields given, never their values, or
//! the error) are sealed with the owner's own data key and bound to the row,
//! so only the owner can read them, and only while their diary is unlocked.
//! A call made while the diary is locked keeps no details. Rows go with
//! their key, and after [`KEPT_SECS`].

use axum::{
    Json,
    body::{Body, Bytes, to_bytes},
    extract::{MatchedPath, Path, Query, Request, State},
    http::{Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{
    AppState,
    auth::{AuthUser, Bearer},
    error::{AppError, AppResult},
    vault,
};

/// How long calls are kept.
pub const KEPT_SECS: i64 = 90 * 86_400;
/// Calls per page of `GET /api/keys/{id}/activity`, by default.
pub const PAGE: i64 = 50;
const MAX_PAGE: i64 = 200;
/// A tool name is the client's to choose: keep it short.
const MAX_TOOL: usize = 64;
/// The most of a request body read to name the fields of a write (the API's
/// own body limit).
const MAX_BODY: usize = 1024 * 1024;

pub(crate) fn aad(user_id: &str, key_id: &str, id: i64) -> String {
    format!("activity:{user_id}:{key_id}:{id}")
}

/// Record a call made with an API key; nothing for a browser session.
/// Failing to record doesn't fail the call.
pub async fn record(state: &AppState, auth: &AuthUser, tool: &str, ok: bool, detail: Value) {
    let Some(key_id) = auth.key_id() else {
        return;
    };
    let tool: String = tool.chars().take(MAX_TOOL).collect();
    // As for entries: a reset can't slip in between the key and the write.
    let _turn = state.keyring.transition(&auth.user_id).await;
    let user_key = state.keyring.get(&auth.user_id);
    let res = state
        .db
        .insert_activity(key_id, &tool, ok, |id| match &user_key {
            Some(k) => Ok(Some(
                k.cipher
                    .encrypt_json(&aad(&auth.user_id, key_id, id), &detail)?,
            )),
            None => Ok(None),
        })
        .await;
    if let Err(e) = res {
        tracing::warn!(key_id, tool, "couldn't record API key activity: {e:#}");
    }
}

/// The names of the entry properties `obj` gives a value (not null, empty
/// text or an empty list), `date` aside. Never the values.
pub fn fields_given(obj: &Value) -> Vec<String> {
    let Some(o) = obj.as_object() else {
        return Vec::new();
    };
    o.iter()
        .filter(|(k, v)| {
            k.as_str() != "date"
                && !v.is_null()
                && v.as_str() != Some("")
                && v.as_array().is_none_or(|a| !a.is_empty())
        })
        .map(|(k, _)| k.clone())
        .collect()
}

/// An error's message as the caller saw it.
pub fn error_text(e: &AppError) -> String {
    match e {
        AppError::Internal(_) => "Internal error".into(),
        other => other.to_string(),
    }
}

// ---- REST ----

/// Middleware on `/api` (inside `throttle::bearer`): record each call made
/// with a valid API key.
pub async fn rest(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let Some(Bearer::Valid(auth)) = req.extensions().get::<Bearer>().cloned() else {
        return next.run(req).await;
    };
    let method = req.method().clone();
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());
    let mut detail = Map::new();
    // Counted from the end: the URI here lacks the `/api` the route has.
    if let Some(i) = route.rsplit('/').position(|p| p == "{day}")
        && let Some(day) = req.uri().path().rsplit('/').nth(i)
    {
        detail.insert("date".into(), json!(day));
    }
    if let Some(q) = req.uri().query() {
        for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
            if k == "from" || k == "to" {
                detail.insert(k.into_owned(), json!(v));
            }
        }
    }

    // A write: the names of the fields it gives.
    let req = if [Method::PUT, Method::PATCH, Method::POST].contains(&method) {
        let (parts, body) = req.into_parts();
        let Ok(bytes) = to_bytes(body, MAX_BODY).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
            detail.insert("fields".into(), json!(fields_given(&v)));
        }
        Request::from_parts(parts, Body::from(bytes))
    } else {
        req
    };

    let resp = next.run(req).await;
    let status = resp.status();
    let (parts, body) = resp.into_parts();
    // API responses are small, already-serialised JSON.
    let bytes = to_bytes(body, usize::MAX).await.unwrap_or_default();
    describe_reply(&mut detail, &route, status, &bytes);
    record(
        &state,
        &auth,
        &format!("{method} {route}"),
        status.is_success(),
        Value::Object(detail),
    )
    .await;
    Response::from_parts(parts, Body::from(bytes))
}

/// What a REST reply says about the call: how many entries (or days) came
/// back, or the error.
fn describe_reply(detail: &mut Map<String, Value>, route: &str, status: StatusCode, body: &Bytes) {
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    if !status.is_success() {
        let error = v["error"]
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| status.to_string());
        detail.insert("error".into(), json!(error));
        detail.remove("fields");
        return;
    }
    match &v {
        Value::Array(a) if route.ends_with("/days") => {
            detail.insert("days".into(), json!(a.len()));
        }
        Value::Array(a) => {
            detail.insert("entries".into(), json!(a.len()));
        }
        Value::Object(o) if o.contains_key("entries_logged") => {
            detail.insert("entries".into(), o["entries_logged"].clone());
            detail.insert("from".into(), o["from"].clone());
            detail.insert("to".into(), o["to"].clone());
        }
        Value::Object(o) if o.contains_key("date") && o.contains_key("mood") => {
            detail.insert("entries".into(), json!(1));
        }
        _ => {}
    }
}

// ---- the activity API ----

#[derive(Deserialize)]
pub struct ActivityQuery {
    /// Only calls older than this row (the previous page's `next`).
    before: Option<i64>,
    limit: Option<i64>,
}

#[derive(Serialize)]
struct Call {
    id: i64,
    at: i64,
    tool: String,
    ok: bool,
    /// `None` when the call was made while the diary was locked.
    detail: Option<Value>,
}

/// `GET /api/keys/{id}/activity?before=&limit=`: a key's calls, newest
/// first, [`PAGE`] at a time; `next` is the `before` of the next page. Needs
/// the diary unlocked, since the details are sealed with its key.
pub async fn list(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    Query(q): Query<ActivityQuery>,
) -> AppResult<Json<Value>> {
    auth.require_session()?;
    let key = vault::key_for(&state, &auth.user_id).await?;
    let limit = q.limit.unwrap_or(PAGE).clamp(1, MAX_PAGE);
    let rows = state
        .db
        .list_activity(&auth.user_id, &id, q.before, limit)
        .await?
        .ok_or(AppError::NotFound)?;
    let next = if rows.len() as i64 == limit {
        rows.last().map(|r| r.id)
    } else {
        None
    };
    let calls: Vec<Call> = rows
        .into_iter()
        .map(|r| Call {
            detail: r.sealed.and_then(|s| {
                key.cipher
                    .decrypt_json(&aad(&auth.user_id, &id, r.id), &s)
                    .ok()
            }),
            id: r.id,
            at: r.at,
            tool: r.tool,
            ok: r.ok,
        })
        .collect();
    Ok(Json(json!({ "calls": calls, "next": next })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_given_names_only_what_has_a_value() {
        let v = json!({
            "date": "2026-12-05", "mood": 3, "journal": "secret", "gratitude": "",
            "emotions": [], "activities": ["walk"], "highlight": null,
        });
        let mut f = fields_given(&v);
        f.sort();
        assert_eq!(f, ["activities", "journal", "mood"]);
        assert!(fields_given(&json!("x")).is_empty());
    }

    #[test]
    fn replies_are_described_without_content() {
        let mut d = Map::new();
        describe_reply(
            &mut d,
            "/api/entries",
            StatusCode::OK,
            &Bytes::from(
                r#"[{"date":"2026-12-01","mood":3,"journal":"secret"},{"date":"2026-12-02","mood":4}]"#,
            ),
        );
        assert_eq!(Value::Object(d.clone()), json!({ "entries": 2 }));

        let mut d = Map::new();
        d.insert("fields".into(), json!(["journal"]));
        describe_reply(
            &mut d,
            "/api/entries/{day}",
            StatusCode::FORBIDDEN,
            &Bytes::from(r#"{"error":"This API key is read-only."}"#),
        );
        assert_eq!(
            Value::Object(d),
            json!({ "error": "This API key is read-only." })
        );
    }
}
