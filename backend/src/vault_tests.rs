//! End-to-end tests for per-user data keys (`vault.rs`), through the real router.
//! Passkeys are played by `soft_passkey.rs`; real authenticators and browsers
//! are tested by hand.

use axum::http::{StatusCode, header};
use serde_json::{Value, json};

use crate::{
    AppState, compat_tests as old,
    crypto::Cipher,
    db::{Db, WRAP_KEK, WRAP_SERVER},
    oidc_tests::{Harness, ORIGIN, TEST_PASSPHRASE, get_with, harness, mcp, put_entry, rw_key},
    soft_passkey::SoftPasskey,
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

/// Create a passkey for the signed-in user, through the real endpoints.
async fn register(h: &Harness, session: &str, id: &str) -> SoftPasskey {
    let mut key = SoftPasskey::new(id.as_bytes());
    let r = h
        .post("/api/auth/register/start", json!({}), Some(session))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert!(r.body["options"]["publicKey"]["extensions"]["prf"].is_object());
    let body = json!({
        "challenge_id": r.body["challenge_id"],
        "credential": key.create(&r.body["options"], ORIGIN),
        "name": id,
    });
    let r = h
        .post("/api/auth/register/finish", body, Some(session))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["passkey_id"], key.id());
    key
}

/// Start a vault ceremony and answer it with `key`, as the browser would:
/// the body for `/api/vault/passkey/finish`.
async fn answer(h: &Harness, session: &str, key: &SoftPasskey, enrol: bool) -> Value {
    let body = if enrol {
        json!({ "passkey_id": key.id() })
    } else {
        json!({})
    };
    let r = h
        .post("/api/vault/passkey/start", body, Some(session))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let options = &r.body["options"];
    let prf = &options["publicKey"]["extensions"]["prf"];
    let salt = if enrol {
        &prf["eval"]["first"]
    } else {
        &prf["evalByCredential"][key.id()]["first"]
    };
    json!({
        "challenge_id": r.body["challenge_id"],
        "credential": key.get(options, ORIGIN),
        "prf": key.prf(salt.as_str().unwrap()),
    })
}

async fn finish(h: &Harness, session: &str, body: Value) -> crate::oidc_tests::Reply {
    h.post("/api/vault/passkey/finish", body, Some(session))
        .await
}

#[tokio::test]
async fn a_passkey_sets_up_and_unlocks() {
    let mut h = harness().await;
    let (_, s) = user_with_session(&h, "a").await;
    let key = register(&h, &s, "key-one").await;
    let r = finish(&h, &s, answer(&h, &s, &key, true).await).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["recovery_code"].as_str().unwrap().len(), 39);
    put_entry(&h, cookie(&s), DAY, "by passkey").await;

    restart(&mut h);
    let r = finish(&h, &s, answer(&h, &s, &key, false).await).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let got = get_with(&h, cookie(&s), &format!("/api/entries/{DAY}")).await;
    assert_eq!(got.body["journal"], "by passkey");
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

#[tokio::test]
async fn guesses_sent_at_once_are_limited_too() {
    let mut h = harness().await;
    let (_, s) = user_with_session(&h, "a").await;
    let code = h.setup_vault(&s).await;
    restart(&mut h);
    let replies = futures_join((0..30).map(|i| {
        let (h, s) = (&h, &s);
        async move {
            if i % 2 == 0 {
                let body = json!({ "passphrase": "wrong wrong wrong" });
                h.post("/api/vault/unlock/passphrase", body, Some(s)).await
            } else {
                let body = json!({ "code": "0000-".repeat(8) });
                h.post("/api/vault/unlock/recovery", body, Some(s)).await
            }
        }
    }))
    .await;
    let count = |status| replies.iter().filter(|r| r.status == status).count();
    assert_eq!(count(StatusCode::BAD_REQUEST), 5);
    assert_eq!(count(StatusCode::TOO_MANY_REQUESTS), 25);
    // The right code waits as well, and nobody else does.
    let r = h
        .post(
            "/api/vault/unlock/recovery",
            json!({ "code": code }),
            Some(&s),
        )
        .await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    let (_, other) = user_with_session(&h, "b").await;
    h.setup_vault(&other).await;
}

/// Run futures concurrently on this task, in an order that interleaves them.
async fn futures_join<F: Future>(futures: impl IntoIterator<Item = F>) -> Vec<F::Output> {
    let mut futures: Vec<_> = futures.into_iter().map(Box::pin).collect();
    let mut out: Vec<Option<F::Output>> = futures.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        for (f, o) in futures.iter_mut().zip(&mut out) {
            if o.is_none()
                && let std::task::Poll::Ready(v) = f.as_mut().poll(cx)
            {
                *o = Some(v);
            }
        }
        if out.iter().all(Option::is_some) {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
    out.into_iter().map(Option::unwrap).collect()
}

async fn delete(h: &Harness, session: &str, path: &str) -> StatusCode {
    h.send(
        axum::http::Request::delete(path)
            .header(header::ORIGIN, ORIGIN)
            .header(header::COOKIE, session)
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .status
}

async fn unlocker_id(h: &Harness, user: &str, kind: &str) -> String {
    let all = h.state.db.list_unlockers(user).await.unwrap();
    all.into_iter().find(|u| u.kind == kind).unwrap().id
}

#[tokio::test]
async fn racing_removals_leave_a_way_to_unlock() {
    let h = harness().await;
    for round in 0..15 {
        let (id, s) = user_with_session(&h, &format!("u{round}")).await;
        h.setup_vault(&s).await;
        let a = register(&h, &s, &format!("a{round}")).await;
        // Another passkey, so that signing in isn't what stops the removal.
        register(&h, &s, &format!("b{round}")).await;
        let r = finish(&h, &s, answer(&h, &s, &a, true).await).await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);

        let passkey = format!("/api/passkeys/{}", a.id());
        let prf = format!("/api/vault/unlockers/{}", unlocker_id(&h, &id, "prf").await);
        let phrase = format!(
            "/api/vault/unlockers/{}",
            unlocker_id(&h, &id, "passphrase").await
        );
        // Through either endpoint that removes the passkey's unlocker.
        let first = if round % 2 == 0 { &passkey } else { &prf };
        let got = futures_join([delete(&h, &s, first), delete(&h, &s, &phrase)]).await;
        let removed = got.iter().filter(|r| **r == StatusCode::OK).count();
        let refused = got.iter().filter(|r| **r == StatusCode::BAD_REQUEST);
        assert_eq!((removed, refused.count()), (1, 1), "{got:?}");
        let left = h.state.db.list_unlockers(&id).await.unwrap();
        assert_eq!(left.len(), 2, "the recovery code and one other");
        assert!(left.iter().any(|u| u.kind != "recovery"));
    }
}

#[tokio::test]
async fn racing_passkey_removals_leave_a_way_to_sign_in() {
    let h = harness().await;
    for round in 0..15 {
        let (id, s) = user_with_session(&h, &format!("u{round}")).await;
        let a = register(&h, &s, &format!("a{round}")).await;
        let b = register(&h, &s, &format!("b{round}")).await;
        let (a, b) = (
            format!("/api/passkeys/{}", a.id()),
            format!("/api/passkeys/{}", b.id()),
        );
        let got = futures_join([delete(&h, &s, &a), delete(&h, &s, &b)]).await;
        assert!(got.contains(&StatusCode::OK), "{got:?}");
        assert!(got.contains(&StatusCode::BAD_REQUEST), "{got:?}");
        assert_eq!(h.state.db.list_passkeys(&id).await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn passkey_answers_are_checked() {
    let mut h = harness().await;
    let (_, s) = user_with_session(&h, "a").await;
    let (_, other) = user_with_session(&h, "b").await;
    let mut one = register(&h, &s, "key-one").await;
    let two = register(&h, &s, "key-two").await;

    // A PRF output that isn't exactly 32 bytes.
    for prf in [json!(null), json!("AAAA"), json!("A".repeat(44))] {
        let mut body = answer(&h, &s, &one, true).await;
        body["prf"] = prf;
        assert_eq!(finish(&h, &s, body).await.status, StatusCode::BAD_REQUEST);
    }
    // Another of the user's passkeys answers.
    let mut body = answer(&h, &s, &one, true).await;
    body["credential"]["id"] = json!(two.id());
    body["credential"]["rawId"] = json!(two.id());
    assert_eq!(finish(&h, &s, body).await.status, StatusCode::BAD_REQUEST);
    // No PIN or biometric.
    one.user_verified = false;
    let body = answer(&h, &s, &one, true).await;
    assert_eq!(finish(&h, &s, body).await.status, StatusCode::BAD_REQUEST);
    one.user_verified = true;
    assert_eq!(vault_state(&h, &s).await, "setup");

    // Someone else can't use, or use up, the ceremony; and it works once.
    let body = answer(&h, &s, &one, true).await;
    let r = finish(&h, &other, body.clone()).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = finish(&h, &s, body.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(finish(&h, &s, body).await.status, StatusCode::BAD_REQUEST);

    // Wrong PRF outputs count as attempts.
    restart(&mut h);
    for i in 0..6 {
        let mut body = answer(&h, &s, &one, false).await;
        body["prf"] = json!("A".repeat(43));
        let expected = if i < 5 {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::TOO_MANY_REQUESTS
        };
        assert_eq!(finish(&h, &s, body).await.status, expected);
    }
}

#[tokio::test]
async fn an_unlock_that_overlaps_a_reset_leaves_no_key() {
    let mut h = harness().await;
    let (id, s) = user_with_session(&h, "a").await;
    h.setup_vault(&s).await;
    restart(&mut h);
    // The unlock derives its key, then waits for the reset to finish.
    let turn = h.state.keyring.transition(&id).await;
    let unlock = h.post(
        "/api/vault/unlock/passphrase",
        json!({ "passphrase": TEST_PASSPHRASE }),
        Some(&s),
    );
    let reset = async {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        h.state.db.reset_vault(&id).await.unwrap();
        drop(turn);
    };
    let (r, ()) = tokio::join!(unlock, reset);
    assert_eq!(r.status, StatusCode::CONFLICT, "{:?}", r.body);
    assert!(h.state.keyring.get(&id).is_none());
    assert_eq!(vault_state(&h, &s).await, "setup");
}

#[tokio::test]
async fn resets_racing_unlocks_and_writes_end_clean() {
    let h = harness().await;
    let (id, s) = user_with_session(&h, "a").await;
    for round in 0..15 {
        h.setup_vault(&s).await;
        if round % 2 == 0 {
            h.post("/api/vault/lock", json!({}), Some(&s)).await;
        }
        let unlock = h.post(
            "/api/vault/unlock/passphrase",
            json!({ "passphrase": TEST_PASSPHRASE }),
            Some(&s),
        );
        let write = put_entry(&h, cookie(&s), DAY, "racing");
        let reset = h.post("/api/vault/reset", json!({ "confirm": "a" }), Some(&s));
        let (_, _, r) = tokio::join!(unlock, write, reset);
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        // No key or entry outlives the vault, so setting up again works.
        assert!(h.state.keyring.get(&id).is_none());
        assert_eq!(h.state.db.count_entries(&id).await.unwrap(), 0);
        assert_eq!(vault_state(&h, &s).await, "setup");
    }
}

// ---------------------------------------------------------------------------
// Databases from before the server key's layer
// ---------------------------------------------------------------------------

/// Put the fixtures' vault into the database as the old version stored it.
async fn old_vault(h: &mut Harness) {
    h.state.cipher = Cipher::from_key(&old::SERVER_KEY).unwrap();
    let db = &h.state.db;
    db.create_user(old::USER, "fixture", "Fixture")
        .await
        .unwrap();
    db.init_meta("key_check", old::b64(old::KEY_CHECK))
        .await
        .unwrap();
    db.insert_passkey(
        "Zml4dHVyZS1yczI1Ni1pZA",
        old::USER,
        "old",
        old::b64(old::SEALED_RS256),
    )
    .await
    .unwrap();
    sqlx::query("INSERT INTO vaults (user_id, created_at) VALUES ($1, 1)")
        .bind(old::USER)
        .execute(&db.pool)
        .await
        .unwrap();
    for (kind, passkey, salt, params, wrapped) in [
        (
            "prf",
            Some("Zml4dHVyZS1yczI1Ni1pZA"),
            old::PRF_SALT.to_vec(),
            None,
            old::WRAPPED_PRF,
        ),
        (
            "passphrase",
            None,
            old::PASSPHRASE_SALT.to_vec(),
            Some(old::PASSPHRASE_PARAMS),
            old::WRAPPED_PASSPHRASE,
        ),
        (
            "recovery",
            None,
            old::RECOVERY_SALT.to_vec(),
            None,
            old::WRAPPED_RECOVERY,
        ),
    ] {
        // The old version's statement: it knows nothing of `wrap_format`.
        sqlx::query(
            "INSERT INTO unlockers (id, user_id, kind, passkey_id, salt, params, wrapped, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(format!("fixture-{kind}"))
        .bind(old::USER)
        .bind(kind)
        .bind(passkey)
        .bind(salt)
        .bind(params)
        .bind(old::b64(wrapped))
        .bind(1i64)
        .execute(&db.pool)
        .await
        .unwrap();
    }
}

fn old_wrapped(id: &str) -> Vec<u8> {
    old::b64(match id {
        "fixture-prf" => old::WRAPPED_PRF,
        "fixture-passphrase" => old::WRAPPED_PASSPHRASE,
        "fixture-recovery" => old::WRAPPED_RECOVERY,
        other => panic!("{other}"),
    })
}

/// Every unlocker of the fixtures' vault, with how often it has been sealed.
async fn assert_format(h: &Harness, format: i64) -> Vec<Vec<u8>> {
    let rows = h.state.db.list_unlockers(old::USER).await.unwrap();
    assert_eq!(rows.len(), 3);
    rows.into_iter()
        .map(|r| {
            assert_eq!(r.wrap_format, format, "{}", r.id);
            let inner = old_wrapped(&r.id);
            if format == WRAP_KEK {
                assert_eq!(r.wrapped, inner);
            } else {
                let aad = format!("dek:v1:{}:{}", old::USER, r.id);
                assert_eq!(*h.state.cipher.decrypt(&aad, &r.wrapped).unwrap(), inner);
            }
            r.wrapped
        })
        .collect()
}

/// The fixtures' passphrase and recovery code still unlock, and give the
/// fixtures' data key.
async fn assert_unlocks(h: &mut Harness) {
    let s = h.session_for(old::USER).await;
    let aad = format!("entry:{}:{DAY}", old::USER);
    let sealed = Cipher::from_key(&old::DEK)
        .unwrap()
        .encrypt_json(&aad, &json!({ "mood": 4, "journal": "from before" }))
        .unwrap();
    h.state
        .db
        .upsert_entry(old::USER, DAY, sealed)
        .await
        .unwrap();
    for (path, body) in [
        ("passphrase", json!({ "passphrase": old::PASSPHRASE })),
        ("recovery", json!({ "code": old::RECOVERY_CODE })),
    ] {
        restart(h);
        assert_eq!(vault_state(h, &s).await, "locked");
        let r = h
            .post(&format!("/api/vault/unlock/{path}"), body, Some(&s))
            .await;
        assert_eq!(r.status, StatusCode::OK, "{path}: {:?}", r.body);
        let got = get_with(h, cookie(&s), &format!("/api/entries/{DAY}")).await;
        assert_eq!(got.body["journal"], "from before");
    }
    // The PRF unlocker: its output is fixed here, so open it directly.
    let rows = h.state.db.list_unlockers(old::USER).await.unwrap();
    let prf = rows.iter().find(|u| u.kind == "prf").unwrap();
    let kek = crate::crypto::hkdf_key(&old::PRF_OUTPUT, &prf.salt, "tidemark/kek/v1/prf");
    assert!(
        crate::vault::unwrap(&h.state.cipher, prf, &kek)
            .unwrap()
            .is_some()
    );
}

async fn start_up(h: &Harness) -> anyhow::Result<()> {
    crate::verify_key(&h.state.db, &h.state.cipher).await?;
    crate::vault::upgrade_unlockers(&h.state.db, &h.state.cipher).await
}

#[tokio::test]
async fn old_unlockers_get_the_server_keys_layer() {
    let mut h = harness().await;
    old_vault(&mut h).await;
    assert_format(&h, WRAP_KEK).await;
    // Also without the upgrade (rows a rolled-back version added).
    assert_unlocks(&mut h).await;

    start_up(&h).await.unwrap();
    let upgraded = assert_format(&h, WRAP_SERVER).await;
    assert_unlocks(&mut h).await;
    // Nothing to do the second time.
    start_up(&h).await.unwrap();
    assert_eq!(assert_format(&h, WRAP_SERVER).await, upgraded);

    // Without the server key, the right passphrase is no use.
    h.state.cipher = Cipher::from_key(&[0x12; 32]).unwrap();
    restart(&mut h);
    let s = h.session_for(old::USER).await;
    let r = h
        .post(
            "/api/vault/unlock/recovery",
            json!({ "code": old::RECOVERY_CODE }),
            Some(&s),
        )
        .await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(vault_state(&h, &s).await, "locked");
}

#[tokio::test]
async fn instances_starting_together_upgrade_once() {
    let mut h = harness().await;
    old_vault(&mut h).await;
    let url = h.state.config.database_url.clone();
    let starts = (0..4).map(|_| {
        let (url, cipher) = (url.clone(), h.state.cipher.clone());
        tokio::spawn(async move {
            let db = Db::connect(&url).await?;
            crate::verify_key(&db, &cipher).await?;
            crate::vault::upgrade_unlockers(&db, &cipher).await
        })
    });
    for r in futures_join(starts).await {
        r.unwrap().unwrap();
    }
    // Sealed once each, not once per instance.
    assert_format(&h, WRAP_SERVER).await;
}

#[tokio::test]
async fn new_databases_can_be_opened_by_several_instances() {
    let dir = std::env::temp_dir().join(format!("tidemark-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let url = crate::oidc_tests::fresh_database(&dir).await;
    // Everything up to the last migration but one, then several at once. Opened
    // again first: SQLite can't drop a column over a connection that read the
    // schema before the column was added, and the pool may still hold one.
    Db::connect(&url).await.unwrap().pool.close().await;
    let db = Db::connect(&url).await.unwrap();
    sqlx::query("DELETE FROM schema_migrations WHERE version = 6")
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE unlockers DROP COLUMN wrap_format")
        .execute(&db.pool)
        .await
        .unwrap();
    let key = Cipher::from_key(&[7; 32]).unwrap();
    let starts = (0..4).map(|_| {
        let (url, key) = (url.clone(), key.clone());
        tokio::spawn(async move {
            let db = Db::connect(&url).await?;
            crate::verify_key(&db, &key).await
        })
    });
    for r in futures_join(starts).await {
        r.unwrap().unwrap();
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn a_failed_upgrade_changes_nothing() {
    let mut h = harness().await;
    old_vault(&mut h).await;
    let (db, cipher) = (&h.state.db, &h.state.cipher);

    // The wrong server key never gets as far as the upgrade.
    let wrong = Cipher::from_key(&[0x12; 32]).unwrap();
    assert!(crate::verify_key(db, &wrong).await.is_err());

    // A value that doesn't open to the old one again.
    let aad = |id: &str| format!("dek:v1:{}:{id}", old::USER);
    let broken = db
        .upgrade_unlockers(
            |r| {
                let data = if r.kind == "recovery" {
                    b"something else"
                } else {
                    &r.wrapped[..]
                };
                cipher.encrypt(&aad(&r.id), data)
            },
            |r| cipher.decrypt(&aad(&r.id), &r.wrapped),
        )
        .await;
    assert!(broken.is_err());
    assert_format(&h, WRAP_KEK).await;

    // Not before the key check exists.
    sqlx::query("DELETE FROM meta")
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(crate::vault::upgrade_unlockers(db, cipher).await.is_err());
    assert_format(&h, WRAP_KEK).await;
}

#[tokio::test]
async fn a_lost_key_check_comes_back_only_for_the_right_key() {
    let mut h = harness().await;
    old_vault(&mut h).await;
    let (db, key) = (&h.state.db, &h.state.cipher);
    let wrong = Cipher::from_key(&[0x12; 32]).unwrap();
    let start = async |key: &Cipher| -> anyhow::Result<()> {
        crate::verify_key(db, key).await?;
        crate::vault::upgrade_unlockers(db, key).await
    };
    let run = async |sql: &'static str| {
        sqlx::query(sql).execute(&db.pool).await.unwrap();
    };
    // A damaged passkey, listed first, doesn't stand for the wrong key.
    db.insert_passkey("damaged", old::USER, "damaged", vec![1; 60])
        .await
        .unwrap();
    run("UPDATE passkeys SET created_at = 0 WHERE id = 'damaged'").await;

    run("DELETE FROM meta").await;
    assert!(start(&wrong).await.is_err());
    // Nothing was stored or resealed for the wrong key.
    assert!(db.get_meta("key_check").await.unwrap().is_none());
    assert_format(&h, WRAP_KEK).await;
    start(key).await.unwrap();
    assert_format(&h, WRAP_SERVER).await;
    assert!(start(&wrong).await.is_err());

    // With only the wrapped data keys left to tell.
    run("DELETE FROM unlockers WHERE kind = 'prf'").await;
    run("DELETE FROM passkeys").await;
    run("DELETE FROM meta").await;
    assert!(start(&wrong).await.is_err());
    assert!(db.get_meta("key_check").await.unwrap().is_none());
    start(key).await.unwrap();
}
