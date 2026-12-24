//! End-to-end tests for the API key activity log (`activity.rs`) and the
//! throttle on failed bearer checks (`throttle.rs`).

use std::net::SocketAddr;

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::Row;

use crate::{
    keys_tests::{bearer, cookie, days_ago, full_entry, rpc, send_json, tool, user},
    oidc_tests::{Harness, TEST_PASSPHRASE, delete, get_with, harness, key_with, rw_key},
};

/// The id of the user's newest key.
async fn newest_key_id(h: &Harness, session: &str) -> String {
    h.get("/api/keys", Some(session)).await.body[0]["id"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn calls(h: &Harness, session: &str, key_id: &str) -> Vec<Value> {
    let r = h
        .get(&format!("/api/keys/{key_id}/activity"), Some(session))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    r.body["calls"].as_array().unwrap().clone()
}

async fn rows(h: &Harness) -> i64 {
    sqlx::query("SELECT COUNT(*) FROM key_activity")
        .fetch_one(&h.state.db.pool)
        .await
        .unwrap()
        .get(0)
}

#[tokio::test]
async fn mcp_and_rest_calls_are_logged_without_content() {
    let h = harness().await;
    let s = user(&h).await;
    let today = days_ago(0);
    let path = format!("/api/entries/{today}");
    // A browser session isn't logged.
    send_json(&h, "PUT", &path, cookie(&s), full_entry()).await;
    let k = rw_key(&h, &s).await;
    let id = newest_key_id(&h, &s).await;
    assert_eq!(rows(&h).await, 0);

    let (err, _) = tool(&h, &k, "list_entries", json!({ "from": days_ago(3) })).await;
    assert!(!err);
    let (err, _) = tool(
        &h,
        &k,
        "log_entry",
        json!({ "date": days_ago(1), "mood": 2, "journal": "very private", "emotions": [] }),
    )
    .await;
    assert!(!err);
    let (err, _) = tool(&h, &k, "get_entry", json!({ "date": "not-a-date" })).await;
    assert!(err);
    // Not tool calls: not logged.
    rpc(&h, &k, "tools/list", json!({})).await;
    assert_eq!(
        get_with(
            &h,
            bearer(&k),
            &format!("/api/entries?from={}", days_ago(5))
        )
        .await
        .status,
        StatusCode::OK
    );
    let r = send_json(
        &h,
        "PUT",
        &format!("/api/entries/{}", days_ago(2)),
        bearer(&k),
        json!({ "mood": 5, "gratitude": "the sea" }),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        get_with(&h, bearer(&k), "/api/summary").await.status,
        StatusCode::OK
    );
    assert_eq!(
        get_with(&h, bearer(&k), "/api/keys").await.status,
        StatusCode::FORBIDDEN
    );

    let c = calls(&h, &s, &id).await;
    let tools: Vec<&str> = c.iter().map(|c| c["tool"].as_str().unwrap()).collect();
    assert_eq!(
        tools,
        [
            "GET /api/keys",
            "GET /api/summary",
            "PUT /api/entries/{day}",
            "GET /api/entries",
            "get_entry",
            "log_entry",
            "list_entries",
        ]
    );
    let by = |t: &str| c.iter().find(|c| c["tool"] == t).unwrap().clone();
    assert_eq!(
        by("list_entries")["detail"],
        json!({ "from": days_ago(3), "to": today, "entries": 1 })
    );
    assert_eq!(
        by("log_entry")["detail"],
        json!({ "date": days_ago(1), "fields": ["journal", "mood"] })
    );
    let failed = by("get_entry");
    assert_eq!(failed["ok"], false);
    assert!(
        failed["detail"]["error"]
            .as_str()
            .unwrap()
            .contains("not a date")
    );
    assert_eq!(
        by("GET /api/entries")["detail"],
        json!({ "from": days_ago(5), "entries": 2 })
    );
    assert_eq!(
        by("PUT /api/entries/{day}")["detail"],
        json!({ "date": days_ago(2), "fields": ["gratitude", "mood"], "entries": 1 })
    );
    assert_eq!(by("GET /api/summary")["detail"]["entries"], 3);
    let refused = by("GET /api/keys");
    assert_eq!(refused["ok"], false);
    assert!(
        refused["detail"]["error"]
            .as_str()
            .unwrap()
            .contains("signing in")
    );

    // No value ever reaches the log, sealed or not.
    let text = Value::Array(c).to_string();
    for secret in ["very private", "the sea", "private words", "sunshine"] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }
    let sealed = sqlx::query("SELECT sealed FROM key_activity")
        .fetch_all(&h.state.db.pool)
        .await
        .unwrap();
    for r in sealed {
        let b: Vec<u8> = r.get(0);
        assert!(!String::from_utf8_lossy(&b).contains("list_entries"));
    }

    // The 7-day count in the key list.
    let keys = h.get("/api/keys", Some(&s)).await.body;
    assert_eq!(keys[0]["calls_7d"], 7);
}

#[tokio::test]
async fn refused_values_are_not_quoted() {
    let h = harness().await;
    let s = user(&h).await;
    let k = rw_key(&h, &s).await;
    let id = newest_key_id(&h, &s).await;

    let (err, v) = tool(&h, &k, "log_entry", json!({ "mood": "made-up secret" })).await;
    assert!(err);
    assert!(v.to_string().contains("'mood'"), "{v}");
    let ev = json!({ "text": "a walk", "sentiment": "made-up secret" });
    let (err, v) = tool(&h, &k, "add_event", ev).await;
    assert!(err);
    assert!(v.to_string().contains("'sentiment'"), "{v}");
    let r = send_json(
        &h,
        "PATCH",
        &format!("/api/entries/{}", days_ago(0)),
        bearer(&k),
        json!({ "sleep_hours": "made-up secret" }),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.to_string().contains("'sleep_hours'"), "{}", r.body);

    let log = Value::Array(calls(&h, &s, &id).await).to_string();
    assert!(log.contains("'mood'"), "{log}");
    assert!(!log.contains("made-up secret"), "{log}");
}

#[tokio::test]
async fn calls_while_locked_keep_no_details() {
    let h = harness().await;
    let s = user(&h).await;
    let k = key_with(&h, &s, json!({})).await;
    let id = newest_key_id(&h, &s).await;
    assert_eq!(
        h.post("/api/vault/lock", json!({}), Some(&s)).await.status,
        StatusCode::OK
    );
    let (err, _) = tool(&h, &k, "get_context", json!({})).await;
    assert!(err);
    assert_eq!(
        get_with(&h, bearer(&k), "/api/days").await.status,
        StatusCode::LOCKED
    );
    // Reading the log needs the diary unlocked.
    assert_eq!(
        h.get(&format!("/api/keys/{id}/activity"), Some(&s))
            .await
            .status,
        StatusCode::LOCKED
    );
    // The count works while locked.
    assert_eq!(h.get("/api/keys", Some(&s)).await.body[0]["calls_7d"], 2);
    let r = h
        .post(
            "/api/vault/unlock/passphrase",
            json!({ "passphrase": TEST_PASSPHRASE }),
            Some(&s),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let c = calls(&h, &s, &id).await;
    assert_eq!(c.len(), 2);
    for call in &c {
        assert_eq!(call["ok"], false);
        assert!(call["detail"].is_null(), "{call}");
    }
    let sealed: i64 = sqlx::query("SELECT COUNT(*) FROM key_activity WHERE sealed IS NOT NULL")
        .fetch_one(&h.state.db.pool)
        .await
        .unwrap()
        .get(0);
    assert_eq!(sealed, 0);
}

#[tokio::test]
async fn details_are_only_the_owners() {
    let h = harness().await;
    let sa = user(&h).await;
    let k = rw_key(&h, &sa).await;
    let id = newest_key_id(&h, &sa).await;
    tool(&h, &k, "get_context", json!({})).await;
    tool(&h, &k, "mood_summary", json!({ "period": "week" })).await;

    // Another user can't see the key's log.
    let b = h.make_user("b").await;
    let sb = h.session_for(&b).await;
    h.setup_vault(&sb).await;
    assert_eq!(
        h.get(&format!("/api/keys/{id}/activity"), Some(&sb))
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    // Nor an API key, even the key itself.
    assert_eq!(
        get_with(&h, bearer(&k), &format!("/api/keys/{id}/activity"))
            .await
            .status,
        StatusCode::FORBIDDEN
    );

    // Details are bound to their row: moved to another row, or to another
    // user's key, they don't open.
    let kb = rw_key(&h, &sb).await;
    let id_b = newest_key_id(&h, &sb).await;
    tool(&h, &kb, "get_context", json!({})).await;
    let first: Vec<u8> = sqlx::query("SELECT sealed FROM key_activity ORDER BY id LIMIT 1")
        .fetch_one(&h.state.db.pool)
        .await
        .unwrap()
        .get(0);
    sqlx::query(
        "UPDATE key_activity SET sealed = $1 WHERE id <> (SELECT MIN(id) FROM key_activity)",
    )
    .bind(first)
    .execute(&h.state.db.pool)
    .await
    .unwrap();
    // Newest first: the key's refused look at its own log, mood_summary, get_context.
    let a = calls(&h, &sa, &id).await;
    assert_eq!(a[0]["tool"], "GET /api/keys/{id}/activity");
    assert!(a[1]["detail"].is_null(), "moved within a key: {}", a[1]);
    assert_eq!(a[2]["detail"], json!({ "entries": 0 }));
    let b = calls(&h, &sb, &id_b).await;
    assert!(b[0]["detail"].is_null(), "moved to another user: {}", b[0]);
}

#[tokio::test]
async fn activity_goes_with_its_key_and_after_90_days() {
    let h = harness().await;
    let s = user(&h).await;
    let k = rw_key(&h, &s).await;
    let id = newest_key_id(&h, &s).await;
    for _ in 0..3 {
        tool(&h, &k, "get_context", json!({})).await;
    }
    // The oldest is past 90 days; the purge removes only it.
    sqlx::query("UPDATE key_activity SET at = $1 WHERE id = (SELECT MIN(id) FROM key_activity)")
        .bind(crate::db::now() - crate::activity::KEPT_SECS - 1)
        .execute(&h.state.db.pool)
        .await
        .unwrap();
    assert_eq!(h.get("/api/keys", Some(&s)).await.body[0]["calls_7d"], 2);
    h.state.db.purge_expired_sessions().await.unwrap();
    assert_eq!(rows(&h).await, 2);
    assert_eq!(calls(&h, &s, &id).await.len(), 2);

    // Revoking the key deletes its log.
    assert_eq!(
        delete(&h, cookie(&s), &format!("/api/keys/{id}")).await,
        StatusCode::OK
    );
    assert_eq!(rows(&h).await, 0);
}

#[tokio::test]
async fn resetting_the_vault_drops_sealed_details() {
    let h = harness().await;
    let s = user(&h).await;
    let k = rw_key(&h, &s).await;
    tool(&h, &k, "get_context", json!({})).await;
    h.state
        .db
        .reset_vault(
            &h.state
                .db
                .session_user(&crate::crypto::sha256_hex(s.split_once('=').unwrap().1))
                .await
                .unwrap()
                .unwrap(),
        )
        .await
        .unwrap();
    let sealed: i64 = sqlx::query("SELECT COUNT(*) FROM key_activity WHERE sealed IS NOT NULL")
        .fetch_one(&h.state.db.pool)
        .await
        .unwrap()
        .get(0);
    assert_eq!((rows(&h).await, sealed), (1, 0));
}

#[tokio::test]
async fn activity_pages_newest_first() {
    let h = harness().await;
    let s = user(&h).await;
    key_with(&h, &s, json!({})).await;
    let id = newest_key_id(&h, &s).await;
    for _ in 0..60 {
        h.state
            .db
            .insert_activity(&id, "get_context", true, |_| Ok(None))
            .await
            .unwrap();
    }
    let page = |q: String| {
        let h = &h;
        let s = &s;
        let id = &id;
        async move {
            let r = h.get(&format!("/api/keys/{id}/activity{q}"), Some(s)).await;
            assert_eq!(r.status, StatusCode::OK);
            r.body
        }
    };
    let first = page(String::new()).await;
    let ids: Vec<i64> = first["calls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_i64().unwrap())
        .collect();
    assert_eq!(ids.len(), crate::activity::PAGE as usize);
    assert!(ids.windows(2).all(|w| w[0] > w[1]), "newest first");
    assert_eq!(first["next"], json!(ids.last().unwrap()));

    let second = page(format!("?before={}", first["next"])).await;
    let rest = second["calls"].as_array().unwrap();
    assert_eq!(rest.len(), 10);
    assert!(rest[0]["id"].as_i64().unwrap() < *ids.last().unwrap());
    assert!(second["next"].is_null());

    let small = page("?limit=7".into()).await;
    assert_eq!(small["calls"].as_array().unwrap().len(), 7);
    // An unknown key is a 404.
    let r = h.get("/api/keys/nope/activity", Some(&s)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

// ---- throttling failed bearer checks ----

fn from(ip: &str, req: Request<Body>) -> Request<Body> {
    let mut req = req;
    let addr: SocketAddr = format!("{ip}:40000").parse().unwrap();
    req.extensions_mut().insert(ConnectInfo(addr));
    req
}

fn days_with(key: &str) -> Request<Body> {
    Request::get("/api/days")
        .header(header::AUTHORIZATION, key)
        .body(Body::empty())
        .unwrap()
}

fn mcp_ping(key: &str) -> Request<Body> {
    Request::post("/mcp")
        .header(header::AUTHORIZATION, key)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }).to_string(),
        ))
        .unwrap()
}

#[tokio::test]
async fn failed_bearer_checks_are_throttled_per_client() {
    let h = harness().await;
    let s = user(&h).await;
    let good = rw_key(&h, &s).await;
    let attacker = "198.51.100.7";

    // Ten wrong keys, over REST and MCP alike, then 429 before any check.
    for i in 0..10 {
        let req = if i % 2 == 0 {
            days_with("Bearer tdm_wrong")
        } else {
            mcp_ping("Bearer tdm_wrong")
        };
        assert_eq!(
            h.send(from(attacker, req)).await.status,
            StatusCode::UNAUTHORIZED
        );
    }
    let r = h.send(from(attacker, days_with("Bearer tdm_wrong"))).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    let wait: u64 = r.headers[header::RETRY_AFTER]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=6).contains(&wait), "{wait}");
    // Even a valid key, from that client.
    assert_eq!(
        h.send(from(attacker, mcp_ping(&good))).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    // Other clients, valid requests and browser sessions aren't affected.
    assert_eq!(
        h.send(from("198.51.100.8", days_with(&good))).await.status,
        StatusCode::OK
    );
    let mut browser = Request::get("/api/days")
        .header(header::COOKIE, &s)
        .body(Body::empty())
        .unwrap();
    browser
        .extensions_mut()
        .insert(ConnectInfo::<SocketAddr>("198.51.100.7:1".parse().unwrap()));
    assert_eq!(h.send(browser).await.status, StatusCode::OK);
    // Successful checks don't use tokens.
    for _ in 0..20 {
        assert_eq!(
            h.send(from("198.51.100.9", days_with(&good))).await.status,
            StatusCode::OK
        );
    }
}

#[tokio::test]
async fn a_bad_bearer_still_reads_as_signed_out() {
    let h = harness().await;
    let r = h
        .send(
            Request::get("/api/auth/status")
                .header(header::AUTHORIZATION, "Bearer tdm_wrong")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body["user"].is_null(), "{:?}", r.body);
    let r = h.send(days_with("Basic abc")).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn forwarded_for_counts_only_behind_a_trusted_proxy() {
    let mut h = harness().await;
    let mut cfg = (*h.state.config).clone();
    cfg.trusted_proxies = crate::throttle::TrustedProxies::parse("10.0.0.1").unwrap();
    h.state.config = std::sync::Arc::new(cfg);
    let via_proxy = |client: &str| {
        let mut req = days_with("Bearer tdm_wrong");
        req.headers_mut()
            .insert("x-forwarded-for", client.parse().unwrap());
        from("10.0.0.1", req)
    };
    for _ in 0..10 {
        assert_eq!(
            h.send(via_proxy("203.0.113.1")).await.status,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        h.send(via_proxy("203.0.113.1")).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    // Another client behind the same proxy has its own bucket.
    assert_eq!(
        h.send(via_proxy("203.0.113.2")).await.status,
        StatusCode::UNAUTHORIZED
    );
    // An untrusted peer can't pick its bucket with the header.
    for _ in 0..10 {
        let mut req = days_with("Bearer tdm_wrong");
        req.headers_mut()
            .insert("x-forwarded-for", "203.0.113.3".parse().unwrap());
        h.send(from("192.0.2.50", req)).await;
    }
    assert_eq!(
        h.send(from("192.0.2.50", days_with("Bearer tdm_wrong")))
            .await
            .status,
        StatusCode::TOO_MANY_REQUESTS
    );
}
