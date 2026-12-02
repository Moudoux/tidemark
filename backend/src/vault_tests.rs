//! End-to-end tests for per-user data keys (`vault.rs`), through the real router.
//! The passkey (PRF) path needs a real authenticator and is tested by hand;
//! it shares wrapping, unwrapping and unlocking with the paths tested here.

use axum::http::{StatusCode, header};
use serde_json::{Value, json};

use crate::{
    AppState,
    oidc_tests::{Harness, TEST_PASSPHRASE, get_with, harness, mcp, put_entry, rw_key},
    vault::Keyring,
};

const DAY: &str = "2026-11-01";

async fn user_with_session(h: &Harness, name: &str) -> (String, String) {
    let id = h.make_user(name).await;
    let session = h.session_for(&id).await;
    (id, session)
}

fn cookie(session: &str) -> (&'static str, &str) {
    (header::COOKIE.as_str(), session)
}

/// What happens to memory when the server restarts: every key is gone.
fn restart(h: &mut Harness) {
    h.state = AppState {
        keyring: Keyring::default(),
        ..h.state.clone()
    };
}

async fn vault_state(h: &Harness, session: &str) -> Value {
    h.get("/api/auth/status", Some(session)).await.body["vault"].clone()
}

#[tokio::test]
async fn setup_is_required_before_the_diary_opens() {
    let h = harness().await;
    let (_, s) = user_with_session(&h, "a").await;
    assert_eq!(vault_state(&h, &s).await, "setup");

    let r = get_with(&h, cookie(&s), "/api/entries").await;
    assert_eq!(r.status, StatusCode::LOCKED);
    assert_eq!(r.body["code"], "vault_setup_required");
    assert_eq!(
        put_entry(&h, cookie(&s), DAY, "x").await,
        StatusCode::LOCKED
    );

    // Too-short passphrases are refused; nothing is created.
    let r = h
        .post(
            "/api/vault/passphrase",
            json!({ "passphrase": "short" }),
            Some(&s),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(vault_state(&h, &s).await, "setup");

    let code = h.setup_vault(&s).await;
    assert_eq!(code.len(), 39);
    assert_eq!(vault_state(&h, &s).await, "unlocked");
    assert_eq!(
        put_entry(&h, cookie(&s), DAY, "hello").await,
        StatusCode::OK
    );

    let info = h.get("/api/vault", Some(&s)).await.body;
    let kinds: Vec<&str> = info["unlockers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds.len(), 2);
    assert!(kinds.contains(&"passphrase") && kinds.contains(&"recovery"));

    // A second setup can't replace the key; it only changes the passphrase.
    let r = h
        .post(
            "/api/vault/passphrase",
            json!({ "passphrase": "another long passphrase" }),
            Some(&s),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body["recovery_code"].is_null());
    let got = get_with(&h, cookie(&s), &format!("/api/entries/{DAY}")).await;
    assert_eq!(got.body["journal"], "hello");
}

#[tokio::test]
async fn restart_locks_until_the_user_unlocks() {
    let mut h = harness().await;
    let (_, s) = user_with_session(&h, "a").await;
    h.setup_vault(&s).await;
    put_entry(&h, cookie(&s), DAY, "before restart").await;

    restart(&mut h);
    assert_eq!(vault_state(&h, &s).await, "locked");
    let r = get_with(&h, cookie(&s), &format!("/api/entries/{DAY}")).await;
    assert_eq!(r.status, StatusCode::LOCKED);
    assert_eq!(r.body["code"], "vault_locked");
    // The session itself still works for everything else.
    assert_eq!(
        h.get("/api/passkeys", Some(&s)).await.status,
        StatusCode::OK
    );

    let r = h
        .post(
            "/api/vault/unlock/passphrase",
            json!({ "passphrase": "not the passphrase" }),
            Some(&s),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(vault_state(&h, &s).await, "locked");

    let r = h
        .post(
            "/api/vault/unlock/passphrase",
            json!({ "passphrase": TEST_PASSPHRASE }),
            Some(&s),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let got = get_with(&h, cookie(&s), &format!("/api/entries/{DAY}")).await;
    assert_eq!(got.body["journal"], "before restart");

    // Lock now: same as a restart, for this user.
    let r = h.post("/api/vault/lock", json!({}), Some(&s)).await;
    assert_eq!(r.body["state"], "locked");
    assert_eq!(
        get_with(&h, cookie(&s), "/api/days").await.status,
        StatusCode::LOCKED
    );
}

#[tokio::test]
async fn one_user_unlocking_leaves_others_locked() {
    let mut h = harness().await;
    let (_, sa) = user_with_session(&h, "a").await;
    let (_, sb) = user_with_session(&h, "b").await;
    h.setup_vault(&sa).await;
    h.setup_vault(&sb).await;
    let kb = rw_key(&h, &sb).await;
    put_entry(&h, cookie(&sb), DAY, "bravo").await;

    restart(&mut h);
    h.post(
        "/api/vault/unlock/passphrase",
        json!({ "passphrase": TEST_PASSPHRASE }),
        Some(&sa),
    )
    .await;
    assert_eq!(vault_state(&h, &sa).await, "unlocked");
    assert_eq!(vault_state(&h, &sb).await, "locked");

    // B's API key and MCP can't read anything until B unlocks.
    let bearer = (header::AUTHORIZATION.as_str(), kb.as_str());
    let r = get_with(&h, bearer, &format!("/api/entries/{DAY}")).await;
    assert_eq!(r.status, StatusCode::LOCKED);
    let out = mcp(&h, &kb, "get_entry", json!({ "date": DAY })).await;
    assert!(out.contains("locked"), "{out}");
    assert!(!out.contains("bravo"));
}

#[tokio::test]
async fn setup_moves_old_entries_to_the_users_key() {
    let h = harness().await;
    let (id, s) = user_with_session(&h, "a").await;
    let aad = format!("entry:{id}:{DAY}");
    let sealed = h
        .state
        .cipher
        .encrypt_json(&aad, &json!({ "mood": 4, "journal": "from before" }))
        .unwrap();
    h.state.db.upsert_entry(&id, DAY, sealed).await.unwrap();
    let info = h.get("/api/vault", Some(&s)).await.body;
    assert_eq!(info["entries_to_migrate"], 1);

    h.setup_vault(&s).await;

    // The server key no longer opens it; the user's key does.
    let row = h.state.db.get_entry(&id, DAY).await.unwrap().unwrap();
    assert!(h.state.cipher.decrypt(&aad, &row.data).is_err());
    let got = get_with(&h, cookie(&s), &format!("/api/entries/{DAY}")).await;
    assert_eq!(got.body["journal"], "from before");
}

#[tokio::test]
async fn recovery_codes_unlock_and_can_be_replaced() {
    let mut h = harness().await;
    let (_, s) = user_with_session(&h, "a").await;
    let old = h.setup_vault(&s).await;
    put_entry(&h, cookie(&s), DAY, "kept").await;
    let new = h
        .post("/api/vault/recovery", json!({}), Some(&s))
        .await
        .body["recovery_code"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(old, new);

    restart(&mut h);
    let r = h
        .post(
            "/api/vault/unlock/recovery",
            json!({ "code": old }),
            Some(&s),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "the old code is gone");
    let r = h
        .post(
            "/api/vault/unlock/recovery",
            json!({ "code": "nope" }),
            Some(&s),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // Typed sloppily: lower case, spaces instead of dashes.
    let typed = new.to_lowercase().replace('-', " ");
    let r = h
        .post(
            "/api/vault/unlock/recovery",
            json!({ "code": typed }),
            Some(&s),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let got = get_with(&h, cookie(&s), &format!("/api/entries/{DAY}")).await;
    assert_eq!(got.body["journal"], "kept");
}

#[tokio::test]
async fn wrong_guesses_are_slowed_down() {
    let mut h = harness().await;
    let (_, s) = user_with_session(&h, "a").await;
    h.setup_vault(&s).await;
    restart(&mut h);
    for _ in 0..5 {
        let r = h
            .post(
                "/api/vault/unlock/passphrase",
                json!({ "passphrase": "wrong wrong wrong" }),
                Some(&s),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
    }
    // Even the right one waits now.
    let r = h
        .post(
            "/api/vault/unlock/passphrase",
            json!({ "passphrase": TEST_PASSPHRASE }),
            Some(&s),
        )
        .await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn the_last_unlock_method_cannot_be_removed() {
    let h = harness().await;
    let (_, s) = user_with_session(&h, "a").await;
    h.setup_vault(&s).await;
    let info = h.get("/api/vault", Some(&s)).await.body;
    let id_of = |kind: &str| {
        info["unlockers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["kind"] == kind)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let delete = |id: String| {
        let h = &h;
        let s = s.clone();
        async move {
            h.send(
                axum::http::Request::delete(format!("/api/vault/unlockers/{id}"))
                    .header(header::ORIGIN, "http://localhost:8080")
                    .header(header::COOKIE, s)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .status
        }
    };
    assert_eq!(delete(id_of("passphrase")).await, StatusCode::BAD_REQUEST);
    assert_eq!(delete(id_of("recovery")).await, StatusCode::BAD_REQUEST);
    assert_eq!(delete("nope".into()).await, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn reset_erases_the_diary_after_confirmation() {
    let mut h = harness().await;
    let (id, s) = user_with_session(&h, "alex").await;
    h.setup_vault(&s).await;
    put_entry(&h, cookie(&s), DAY, "lost").await;
    restart(&mut h);

    let r = h
        .post(
            "/api/vault/reset",
            json!({ "confirm": "someone" }),
            Some(&s),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(h.state.db.count_entries(&id).await.unwrap(), 1);

    let r = h
        .post("/api/vault/reset", json!({ "confirm": "alex" }), Some(&s))
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(h.state.db.count_entries(&id).await.unwrap(), 0);
    assert_eq!(vault_state(&h, &s).await, "setup");
    h.setup_vault(&s).await;
    assert_eq!(
        put_entry(&h, cookie(&s), DAY, "fresh").await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn api_keys_cannot_manage_the_vault() {
    let h = harness().await;
    let (_, s) = user_with_session(&h, "a").await;
    h.setup_vault(&s).await;
    let key = rw_key(&h, &s).await;
    let bearer = (header::AUTHORIZATION.as_str(), key.as_str());
    assert_eq!(
        get_with(&h, bearer, "/api/vault").await.status,
        StatusCode::FORBIDDEN
    );
    // No passkey can unlock yet, so the passkey route explains instead.
    let r = h
        .post("/api/vault/passkey/start", json!({}), Some(&s))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}
