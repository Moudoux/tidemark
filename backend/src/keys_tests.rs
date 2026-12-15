//! End-to-end tests for API key permissions (`keys.rs`), through the real
//! router, over both REST and MCP.

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};

use crate::oidc_tests::{
    Harness, ORIGIN, Reply, delete, get_with, harness, key_body, key_with, rw_key,
};

/// A user with an unlocked diary; returns their session cookie.
pub(crate) async fn user(h: &Harness) -> String {
    let id = h.make_user("me").await;
    let s = h.session_for(&id).await;
    h.setup_vault(&s).await;
    s
}

pub(crate) fn days_ago(n: i64) -> String {
    crate::day::Day::today().minus_days(n).to_string()
}

pub(crate) fn full_entry() -> Value {
    json!({
        "mood": 4, "happiness": 7, "sleep_hours": 7.5, "emotions": ["calm"],
        "activities": ["walk"], "highlight": "met a friend", "highlight_sentiment": "positive",
        "gratitude": "sunshine", "journal": "private words",
    })
}

pub(crate) async fn send_json(
    h: &Harness,
    method: &str,
    path: &str,
    auth: (&str, &str),
    body: Value,
) -> Reply {
    h.send(
        Request::builder()
            .method(method)
            .uri(path)
            .header(header::ORIGIN, ORIGIN)
            .header(auth.0, auth.1)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
}

pub(crate) fn cookie(s: &str) -> (&'static str, &str) {
    (header::COOKIE.as_str(), s)
}

pub(crate) fn bearer(k: &str) -> (&'static str, &str) {
    (header::AUTHORIZATION.as_str(), k)
}

/// A JSON-RPC call to `/mcp`; returns the reply.
pub(crate) async fn rpc(h: &Harness, key: &str, method: &str, params: Value) -> Reply {
    h.send(
        Request::post("/mcp")
            .header(header::AUTHORIZATION, key)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params })
                    .to_string(),
            ))
            .unwrap(),
    )
    .await
}

/// A tool call; returns (is_error, the result: JSON, or the error text).
pub(crate) async fn tool(h: &Harness, key: &str, name: &str, args: Value) -> (bool, Value) {
    let r = rpc(
        h,
        key,
        "tools/call",
        json!({ "name": name, "arguments": args }),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let res = &r.body["result"];
    let text = res["content"][0]["text"].as_str().unwrap();
    let is_error = res["isError"].as_bool().unwrap();
    (
        is_error,
        serde_json::from_str(text).unwrap_or_else(|_| json!(text)),
    )
}

async fn tool_names(h: &Harness, key: &str) -> Vec<String> {
    rpc(h, key, "tools/list", json!({})).await.body["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn new_keys_are_checked() {
    let h = harness().await;
    let s = user(&h).await;
    let now = crate::db::now();
    for (body, why) in [
        (json!({ "name": "k", "scope": "read" }), "the old body"),
        (
            json!({ "name": "k", "expires_at": now + 86_400, "permissions": { "write": false, "admin": true } }),
            "an unknown permission",
        ),
        (
            json!({ "name": "k", "expires_at": now + 86_400, "permissions": { "hidden": ["mood"] } }),
            "hiding the mood",
        ),
        (
            json!({ "name": "k", "expires_at": now + 60, "permissions": {} }),
            "expiring within the hour",
        ),
        (
            json!({ "name": "k", "expires_at": now + 367 * 86_400, "permissions": {} }),
            "expiring after a year",
        ),
        (
            json!({ "name": "k", "expires_at": now + 86_400, "permissions": { "history_days": 0 } }),
            "a zero-day window",
        ),
    ] {
        let r = h.post("/api/keys", body, Some(&s)).await;
        assert!(r.status.is_client_error(), "{why}: {:?}", r.status);
    }
    assert_eq!(h.get("/api/keys", Some(&s)).await.body, json!([]));

    let r = h
        .post(
            "/api/keys",
            key_body(
                "k",
                json!({ "hidden": ["journal", "scales", "journal"], "history_days": 30 }),
            ),
            Some(&s),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert!(r.body["key"].as_str().unwrap().starts_with("tdm_"));
    assert_eq!(
        r.body["permissions"],
        json!({ "write": false, "hidden": ["scales", "journal"], "history_days": 30 })
    );
    let listed = &h.get("/api/keys", Some(&s)).await.body[0];
    assert!(listed.get("key").is_none() && listed.get("key_hash").is_none());
    assert_eq!(listed["expired"], false);

    // At most MAX_KEYS.
    for _ in 1..crate::keys::MAX_KEYS {
        key_with(&h, &s, json!({})).await;
    }
    let r = h
        .post("/api/keys", key_body("k", json!({})), Some(&s))
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn making_or_widening_a_key_needs_the_diary_unlocked() {
    let h = harness().await;
    let s = user(&h).await;
    let narrow = key_with(&h, &s, json!({ "hidden": ["journal"], "history_days": 7 })).await;
    let id = h.get("/api/keys", Some(&s)).await.body[0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        h.post("/api/vault/lock", json!({}), Some(&s)).await.status,
        StatusCode::OK
    );

    let r = h
        .post("/api/keys", key_body("k", json!({})), Some(&s))
        .await;
    assert_eq!(r.status, StatusCode::LOCKED);

    let path = format!("/api/keys/{id}");
    let widen = json!({ "name": "k", "permissions": { "hidden": [], "history_days": 7 } });
    assert_eq!(
        send_json(&h, "PATCH", &path, cookie(&s), widen)
            .await
            .status,
        StatusCode::LOCKED
    );
    let narrow_more = json!({ "name": "renamed", "permissions": { "hidden": ["journal", "gratitude"], "history_days": 3 } });
    assert_eq!(
        send_json(&h, "PATCH", &path, cookie(&s), narrow_more)
            .await
            .status,
        StatusCode::OK
    );
    let k = &h.get("/api/keys", Some(&s)).await.body[0];
    assert_eq!(k["name"], "renamed");
    assert_eq!(k["permissions"]["hidden"], json!(["gratitude", "journal"]));

    // Keys can't manage keys, and another user's key can't be changed.
    let r = send_json(
        &h,
        "PATCH",
        &path,
        bearer(&narrow),
        json!({ "name": "x", "permissions": {} }),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let other = h.make_user("other").await;
    let so = h.session_for(&other).await;
    let r = send_json(
        &h,
        "PATCH",
        &path,
        cookie(&so),
        json!({ "name": "x", "permissions": {} }),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn expired_keys_stop_working() {
    let h = harness().await;
    let s = user(&h).await;
    let k = rw_key(&h, &s).await;
    assert_eq!(
        get_with(&h, bearer(&k), "/api/days").await.status,
        StatusCode::OK
    );
    sqlx::query("UPDATE api_keys SET expires_at = $1")
        .bind(crate::db::now() - 1)
        .execute(&h.state.db.pool)
        .await
        .unwrap();
    assert_eq!(
        get_with(&h, bearer(&k), "/api/days").await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        rpc(&h, &k, "tools/list", json!({})).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(h.get("/api/keys", Some(&s)).await.body[0]["expired"], true);

    // Listed for 30 days, then the cleanup deletes it.
    h.state.db.purge_expired_sessions().await.unwrap();
    assert_eq!(
        h.get("/api/keys", Some(&s))
            .await
            .body
            .as_array()
            .unwrap()
            .len(),
        1
    );
    sqlx::query("UPDATE api_keys SET expires_at = $1")
        .bind(crate::db::now() - crate::keys::EXPIRED_KEPT_SECS - 1)
        .execute(&h.state.db.pool)
        .await
        .unwrap();
    h.state.db.purge_expired_sessions().await.unwrap();
    assert_eq!(h.get("/api/keys", Some(&s)).await.body, json!([]));
}

#[tokio::test]
async fn hidden_fields_are_empty_everywhere() {
    let h = harness().await;
    let s = user(&h).await;
    let today = days_ago(0);
    let r = send_json(
        &h,
        "PUT",
        &format!("/api/entries/{today}"),
        cookie(&s),
        full_entry(),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let k = key_with(
        &h,
        &s,
        json!({ "hidden": ["journal", "gratitude", "highlight", "scales"] }),
    )
    .await;

    let e = get_with(&h, bearer(&k), &format!("/api/entries/{today}"))
        .await
        .body;
    assert_eq!(e["mood"], 4);
    assert_eq!(e["emotions"], json!(["calm"]));
    assert_eq!(e["sleep_hours"], 7.5);
    for hidden in [
        "journal",
        "gratitude",
        "highlight",
        "highlight_sentiment",
        "happiness",
    ] {
        assert!(e[hidden].is_null(), "{hidden}: {e}");
    }
    let summary = get_with(&h, bearer(&k), "/api/summary").await.body;
    let text = summary.to_string();
    assert!(
        !text.contains("private words")
            && !text.contains("sunshine")
            && !text.contains("met a friend")
    );
    assert!(text.contains("calm"));

    // Over MCP too, and nowhere in any tool's result.
    for (name, args) in [
        ("get_context", json!({})),
        ("list_entries", json!({})),
        ("get_entry", json!({ "date": today })),
        ("mood_summary", json!({ "period": "year" })),
    ] {
        let (err, v) = tool(&h, &k, name, args).await;
        assert!(!err, "{name}: {v}");
        let text = v.to_string();
        for secret in ["private words", "sunshine", "met a friend"] {
            assert!(!text.contains(secret), "{name} leaked {secret}");
        }
    }
    let (_, ctx) = tool(&h, &k, "get_context", json!({})).await;
    assert_eq!(
        ctx["access"]["hidden_fields"],
        json!(["scales", "highlight", "gratitude", "journal"])
    );
    let init = rpc(
        &h,
        &k,
        "initialize",
        json!({ "protocolVersion": "2025-06-18" }),
    )
    .await;
    let instructions = init.body["result"]["instructions"].as_str().unwrap();
    assert!(
        instructions.contains("journal") && instructions.contains("read-only"),
        "{instructions}"
    );
}

#[tokio::test]
async fn writes_keep_what_the_key_cannot_see() {
    let h = harness().await;
    let s = user(&h).await;
    let today = days_ago(0);
    let path = format!("/api/entries/{today}");
    send_json(&h, "PUT", &path, cookie(&s), full_entry()).await;
    let k = key_with(
        &h,
        &s,
        json!({ "write": true, "hidden": ["journal", "gratitude"] }),
    )
    .await;

    // The tool list and schema follow the key.
    let names = tool_names(&h, &k).await;
    assert!(names.contains(&"log_entry".to_string()));
    assert!(!names.contains(&"add_journal_note".to_string()));
    let list = rpc(&h, &k, "tools/list", json!({})).await.body;
    let log = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "log_entry")
        .unwrap()
        .clone();
    let props = log["inputSchema"]["properties"].as_object().unwrap();
    assert!(props.contains_key("mood") && props.contains_key("emotions"));
    assert!(!props.contains_key("journal") && !props.contains_key("gratitude"));

    // Setting a hidden field is refused, over REST and MCP.
    let r = send_json(
        &h,
        "PUT",
        &path,
        bearer(&k),
        json!({ "mood": 2, "journal": "overwrite" }),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let (err, _) = tool(&h, &k, "log_entry", json!({ "mood": 2, "gratitude": "x" })).await;
    assert!(err);
    let (err, _) = tool(&h, &k, "add_journal_note", json!({ "text": "x" })).await;
    assert!(err);

    // Not even with a null, which clears a field.
    let (err, _) = tool(&h, &k, "log_entry", json!({ "journal": null })).await;
    assert!(err);

    // Changing some fields keeps the others, hidden or not.
    let (err, v) = tool(
        &h,
        &k,
        "log_entry",
        json!({ "mood": 2, "emotions": ["tired"] }),
    )
    .await;
    assert!(!err, "{v}");
    assert!(v["saved"]["journal"].is_null());
    let e = get_with(&h, cookie(&s), &path).await.body;
    assert_eq!(e["mood"], 2);
    assert_eq!(e["emotions"], json!(["tired"]));
    assert_eq!(e["journal"], "private words");
    assert_eq!(e["gratitude"], "sunshine");
    assert_eq!(e["activities"], json!(["walk"]));
    assert_eq!(e["happiness"], 7);

    // A PUT replaces the visible fields, and still keeps the hidden ones.
    let r = send_json(&h, "PUT", &path, bearer(&k), json!({ "mood": 3 })).await;
    assert_eq!(r.status, StatusCode::OK);
    let e = get_with(&h, cookie(&s), &path).await.body;
    assert_eq!(e["activities"], json!([]));
    assert_eq!(e["journal"], "private words");

    // It can't delete what it can't fully see.
    assert_eq!(delete(&h, bearer(&k), &path).await, StatusCode::FORBIDDEN);
    assert_eq!(get_with(&h, cookie(&s), &path).await.status, StatusCode::OK);

    // A read-only key gets no write tools and can't write.
    let ro = key_with(&h, &s, json!({})).await;
    let names = tool_names(&h, &ro).await;
    assert!(
        !names
            .iter()
            .any(|n| ["log_entry", "add_journal_note", "add_event"].contains(&n.as_str()))
    );
    let r = send_json(&h, "PUT", &path, bearer(&ro), json!({ "mood": 1 })).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(delete(&h, bearer(&ro), &path).await, StatusCode::FORBIDDEN);

    // A full read & write key can delete.
    let rw = rw_key(&h, &s).await;
    assert_eq!(delete(&h, bearer(&rw), &path).await, StatusCode::OK);
}

#[tokio::test]
async fn days_outside_the_window_do_not_exist() {
    let h = harness().await;
    let s = user(&h).await;
    for (n, j) in [
        (0, "today-note"),
        (6, "edge-note"),
        (7, "old-note"),
        (400, "ancient-note"),
    ] {
        let mut e = full_entry();
        e["journal"] = json!(j);
        let r = send_json(
            &h,
            "PUT",
            &format!("/api/entries/{}", days_ago(n)),
            cookie(&s),
            e,
        )
        .await;
        assert_eq!(r.status, StatusCode::OK);
    }
    let k = key_with(&h, &s, json!({ "write": true, "history_days": 7 })).await;

    let days = get_with(&h, bearer(&k), "/api/days").await.body;
    assert_eq!(days, json!([days_ago(6), days_ago(0)]));
    let listed = get_with(
        &h,
        bearer(&k),
        &format!("/api/entries?from={}", days_ago(1000)),
    )
    .await
    .body;
    assert_eq!(listed.as_array().unwrap().len(), 2);
    // The client's `today` can't move the window back: the window counts
    // from the server's today, so a range ending 400 days ago is empty.
    let listed = get_with(
        &h,
        bearer(&k),
        &format!(
            "/api/entries?from={}&today={}",
            days_ago(1000),
            days_ago(400)
        ),
    )
    .await
    .body;
    assert_eq!(listed, json!([]));
    let old = format!("/api/entries/{}", days_ago(7));
    assert_eq!(
        get_with(&h, bearer(&k), &old).await.status,
        StatusCode::NOT_FOUND
    );

    let (_, v) = tool(&h, &k, "get_entry", json!({ "date": days_ago(400) })).await;
    assert!(v["entry"].is_null());
    let (_, v) = tool(&h, &k, "mood_summary", json!({ "period": "year" })).await;
    let text = v.to_string();
    assert!(!text.contains("old-note") && !text.contains("ancient-note"));
    let (err, _) = tool(
        &h,
        &k,
        "mood_summary",
        json!({ "from": days_ago(500), "to": days_ago(300) }),
    )
    .await;
    assert!(err, "a range entirely before the window is refused");

    // No writes before the window either, whatever the day holds.
    let r = send_json(&h, "PUT", &old, bearer(&k), json!({ "mood": 1 })).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(delete(&h, bearer(&k), &old).await, StatusCode::FORBIDDEN);
    let (err, _) = tool(
        &h,
        &k,
        "add_journal_note",
        json!({ "date": days_ago(7), "text": "x", "mood": 3 }),
    )
    .await;
    assert!(err);
    let e = get_with(&h, cookie(&s), &old).await.body;
    assert_eq!(e["journal"], "old-note");
}

#[tokio::test]
async fn mcp_refuses_foreign_origins() {
    let h = harness().await;
    let s = user(&h).await;
    let k = rw_key(&h, &s).await;
    let req = |origin: &str| {
        Request::post("/mcp")
            .header(header::AUTHORIZATION, &k)
            .header(header::ORIGIN, origin)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }).to_string(),
            ))
            .unwrap()
    };
    assert_eq!(
        h.send(req("https://evil.example")).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(h.send(req(ORIGIN)).await.status, StatusCode::OK);
}

#[tokio::test]
async fn upgrading_keeps_existing_keys_working() {
    let h = harness().await;
    let s = user(&h).await;
    let uid = h
        .state
        .db
        .session_user(&crate::crypto::sha256_hex(s.split_once('=').unwrap().1))
        .await
        .unwrap()
        .unwrap();
    // Undo migration 4, add keys as v3 made them, then migrate again.
    let db = &h.state.db;
    for stmt in [
        "ALTER TABLE api_keys DROP COLUMN permissions",
        "ALTER TABLE api_keys DROP COLUMN expires_at",
        "DELETE FROM schema_migrations WHERE version = 4",
    ] {
        sqlx::query(stmt).execute(&db.pool).await.unwrap();
    }
    for (id, hash, scope) in [("r", "hash-r", "read"), ("rw", "hash-rw", "readwrite")] {
        sqlx::query("INSERT INTO api_keys (id, user_id, name, prefix, key_hash, scope, created_at) VALUES ($1, $2, $1, 'tdm_x', $3, $4, 1)")
            .bind(id)
            .bind(&uid)
            .bind(hash)
            .bind(scope)
            .execute(&db.pool)
            .await
            .unwrap();
    }
    let path = h.state.config.database_url.clone();
    let db = crate::db::Db::connect(&path).await.unwrap();
    let r = db.find_api_key("hash-r").await.unwrap().unwrap();
    let rw = db.find_api_key("hash-rw").await.unwrap().unwrap();
    assert_eq!(r.expires_at, None);
    assert_eq!(
        crate::keys::Permissions::parse(&r.permissions),
        crate::keys::Permissions {
            write: false,
            ..crate::keys::Permissions::full()
        }
    );
    assert_eq!(
        crate::keys::Permissions::parse(&rw.permissions),
        crate::keys::Permissions::full()
    );
}
