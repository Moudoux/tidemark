//! End-to-end tests for events, optional moods and days written before
//! either existed, through the real router. All entries are made up.

use axum::http::StatusCode;
use serde_json::{Value, json};

use crate::{
    day::Day,
    entries::entry_aad,
    keys_tests::{bearer, cookie, days_ago, full_entry, rpc, send_json, tool, user},
    oidc_tests::{Harness, delete, get_with, harness, key_with, rw_key},
};

async fn add(h: &Harness, s: &str, date: &str, ev: Value) -> Value {
    let r = send_json(
        h,
        "POST",
        &format!("/api/entries/{date}/events"),
        cookie(s),
        ev,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    r.body
}

async fn day(h: &Harness, s: &str, date: &str) -> Value {
    get_with(h, cookie(s), &format!("/api/entries/{date}"))
        .await
        .body
}

/// Seal `plain` as a day's row, byte for byte as given.
async fn store_raw(h: &Harness, date: &str, plain: &Value) {
    let uid = h.state.db.first_user().await.unwrap().unwrap().id;
    let key = h.state.keyring.get(&uid).unwrap();
    let sealed = key
        .cipher
        .encrypt_json(&entry_aad(&uid, date), plain)
        .unwrap();
    h.state.db.upsert_entry(&uid, date, sealed).await.unwrap();
}

/// What's stored for a day, decrypted.
async fn stored_raw(h: &Harness, date: &str) -> Value {
    let uid = h.state.db.first_user().await.unwrap().unwrap().id;
    let key = h.state.keyring.get(&uid).unwrap();
    let row = h.state.db.get_entry(&uid, date).await.unwrap().unwrap();
    key.cipher
        .decrypt_json(&entry_aad(&uid, date), &row.data)
        .unwrap()
}

/// A day exactly as the version before events sealed it.
fn old_day() -> Value {
    json!({
        "mood": 2, "happiness": 3, "stress": 8, "energy": null, "anxiety": 7,
        "sleep_hours": 5.5, "sleep_quality": 4, "emotions": ["tired"], "activities": ["work"],
        "highlight": "made-up highlight", "highlight_sentiment": "neutral",
        "gratitude": "made-up gratitude", "journal": "made-up journal",
    })
}

#[tokio::test]
async fn one_sentence_is_enough_and_a_day_holds_several() {
    let h = harness().await;
    let s = user(&h).await;
    let today = days_ago(0);
    let e = add(&h, &s, &today, json!({ "text": " Fixed the bike " })).await;
    assert_eq!(e["mood"], Value::Null);
    assert_eq!(e["events"][0]["text"], "Fixed the bike");
    assert_eq!(e["events"][0]["kind"], "event");

    add(
        &h,
        &s,
        &today,
        json!({ "text": "Late", "time": "18:30", "sentiment": "bad" }),
    )
    .await;
    add(
        &h,
        &s,
        &today,
        json!({ "text": "Early", "time": "07:05", "sentiment": "good", "emotions": ["Happy"], "activities": ["walk"] }),
    )
    .await;
    add(
        &h,
        &s,
        &today,
        json!({ "kind": "journal", "text": "A normal day", "time": "21:00" }),
    )
    .await;
    let e = add(
        &h,
        &s,
        &today,
        json!({ "kind": "feeling", "emotions": ["calm"], "time": "12:00" }),
    )
    .await;
    let order: Vec<&str> = e["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["time"].as_str().unwrap_or("-"))
        .collect();
    assert_eq!(order, ["-", "07:05", "12:00", "18:30", "21:00"]);

    for bad in [
        json!({}),
        json!({ "text": "  " }),
        json!({ "kind": "journal", "emotions": ["calm"] }),
        json!({ "kind": "feeling" }),
        json!({ "text": "x", "time": "24:00" }),
        json!({ "text": "x", "time": "7:05" }),
        json!({ "text": "x", "time": "12:60" }),
    ] {
        let r = send_json(
            &h,
            "POST",
            &format!("/api/entries/{today}/events"),
            cookie(&s),
            bad.clone(),
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
    }
}

#[tokio::test]
async fn saving_the_day_never_touches_its_events() {
    let h = harness().await;
    let s = user(&h).await;
    let today = days_ago(0);
    let path = format!("/api/entries/{today}");
    let e = add(&h, &s, &today, json!({ "text": "keep me" })).await;

    // A tab that doesn't know about events.
    let r = send_json(&h, "PUT", &path, cookie(&s), full_entry()).await;
    assert_eq!(r.body["events"], e["events"]);
    let r = send_json(&h, "PATCH", &path, cookie(&s), json!({ "mood": 5 })).await;
    assert_eq!(r.body["events"], e["events"]);
    assert_eq!(r.body["mood"], 5);
    assert_eq!(r.body["journal"], "private words");

    // Sending back what was read is fine, changed events are not.
    let mut whole = day(&h, &s, &today).await;
    let r = send_json(&h, "PUT", &path, cookie(&s), whole.clone()).await;
    assert_eq!(r.status, StatusCode::OK);
    whole["events"][0]["text"] = json!("changed");
    let r = send_json(&h, "PUT", &path, cookie(&s), whole).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    for bad in [
        json!({ "events": [] }),
        json!({ "mood": 6 }),
        json!({ "moood": 3 }),
    ] {
        let r = send_json(&h, "PATCH", &path, cookie(&s), bad).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn events_can_be_changed_and_removed_one_by_one() {
    let h = harness().await;
    let s = user(&h).await;
    let today = days_ago(0);
    let e = add(&h, &s, &today, json!({ "text": "one" })).await;
    let id = e["events"][0]["id"].as_str().unwrap().to_string();
    let path = format!("/api/entries/{today}/events/{id}");
    let r = send_json(
        &h,
        "PUT",
        &path,
        cookie(&s),
        json!({ "id": "other", "text": "two", "sentiment": "mixed" }),
    )
    .await;
    assert_eq!(r.body["events"][0]["text"], "two");
    assert_eq!(r.body["events"][0]["id"], json!(id));

    assert_eq!(
        delete(&h, cookie(&s), &format!("/api/entries/{today}/events/nope")).await,
        StatusCode::NOT_FOUND
    );
    // The last thing in a day takes the day with it.
    assert_eq!(delete(&h, cookie(&s), &path).await, StatusCode::OK);
    assert_eq!(h.get("/api/days", Some(&s)).await.body, json!([]));

    // Likewise when the only field is cleared.
    let path = format!("/api/entries/{today}");
    send_json(&h, "PATCH", &path, cookie(&s), json!({ "mood": 3 })).await;
    let r = send_json(&h, "PATCH", &path, cookie(&s), json!({ "mood": null })).await;
    assert_eq!((r.status, r.body), (StatusCode::OK, Value::Null));
    assert_eq!(h.get("/api/days", Some(&s)).await.body, json!([]));
}

#[tokio::test]
async fn adding_at_the_same_time_loses_nothing() {
    let h = harness().await;
    let s = user(&h).await;
    let today = days_ago(0);
    let texts = ["a", "b", "c", "d"];
    let [a, b, c, d] = texts.map(|t| add(&h, &s, &today, json!({ "text": t })));
    tokio::join!(a, b, c, d);
    assert_eq!(
        day(&h, &s, &today).await["events"]
            .as_array()
            .unwrap()
            .len(),
        texts.len()
    );
}

#[tokio::test]
async fn days_from_before_events_still_work() {
    let h = harness().await;
    let s = user(&h).await;
    let (old, oldest) = (days_ago(3), days_ago(4));
    store_raw(&h, &old, &old_day()).await;
    store_raw(&h, &oldest, &json!({ "mood": 4 })).await;

    let e = day(&h, &s, &old).await;
    for (k, v) in old_day().as_object().unwrap() {
        assert_eq!(&e[k], v, "{k}");
    }
    assert_eq!(e["events"], json!([]));

    // Adding to one keeps everything that was there.
    add(&h, &s, &old, json!({ "text": "remembered later" })).await;
    let k = rw_key(&h, &s).await;
    let (err, v) = tool(&h, &k, "log_entry", json!({ "date": old, "mood": 3 })).await;
    assert!(!err, "{v}");
    let raw = stored_raw(&h, &old).await;
    assert_eq!(raw["stress"], 8);
    assert_eq!(raw["highlight"], "made-up highlight");
    assert_eq!(raw["mood"], 3);
    assert_eq!(raw["events"][0]["text"], "remembered later");

    let (_, v) = tool(&h, &k, "mood_summary", json!({ "period": "week" })).await;
    assert_eq!(v["averages"]["stress"], 8.0);
    assert_eq!(v["averages"]["mood"], 3.5);
    assert_eq!(v["highlights"][0]["text"], "made-up highlight");
    assert_eq!(v["events"][0]["text"], "remembered later");
    assert_eq!(v["event_counts"]["mixed"], 1);
}

#[tokio::test]
async fn a_missing_mood_is_left_out_of_what_is_stored() {
    // `null` there would make the version before events fail on every range
    // with that day, after a rollback.
    let h = harness().await;
    let s = user(&h).await;
    let today = days_ago(0);
    add(&h, &s, &today, json!({ "text": "x" })).await;
    let raw = stored_raw(&h, &today).await;
    assert!(!raw.as_object().unwrap().contains_key("mood"), "{raw}");
}

#[tokio::test]
async fn summaries_cope_without_moods_and_scales() {
    let h = harness().await;
    let s = user(&h).await;
    for (n, ev) in [
        (
            0,
            json!({ "text": "x", "emotions": ["calm"], "sentiment": "good" }),
        ),
        (
            0,
            json!({ "text": "y", "emotions": ["calm"], "sentiment": "bad" }),
        ),
        (1, json!({ "kind": "feeling", "emotions": ["calm"] })),
    ] {
        add(&h, &s, &days_ago(n), ev).await;
    }
    let v = h.get("/api/summary", Some(&s)).await.body;
    assert_eq!(v["entries_logged"], 2);
    assert_eq!(v["days_with_mood"], 0);
    assert!(v["averages"]["mood"].is_null() && v["mood_trend"].is_null());
    assert_eq!(v["mood_distribution"], json!([0, 0, 0, 0, 0]));
    assert_eq!(v["toughest_days"], json!([]));
    assert_eq!(
        v["emotions"],
        json!([{ "name": "calm", "count": 2, "avg_mood": null, "mood_delta": null }])
    );
    assert_eq!(
        v["event_counts"],
        json!({ "events": 2, "journal_notes": 0, "feelings": 1, "good": 1, "mixed": 0, "bad": 1 })
    );

    // A mood on one of the days counts for that day only.
    let path = format!("/api/entries/{}", days_ago(0));
    send_json(&h, "PATCH", &path, cookie(&s), json!({ "mood": 4 })).await;
    let v = h.get("/api/summary", Some(&s)).await.body;
    assert_eq!(v["averages"]["mood"], 4.0);
    assert_eq!(v["days_with_mood"], 1);
}

/// Everything a key can read, as one string.
async fn all_reads(h: &Harness, k: &str, date: &str) -> String {
    let mut out = String::new();
    for path in [
        "/api/entries".to_string(),
        format!("/api/entries/{date}"),
        "/api/summary".into(),
    ] {
        out += &get_with(h, bearer(k), &path).await.body.to_string();
    }
    for (name, args) in [
        ("get_context", json!({})),
        ("list_entries", json!({})),
        ("get_entry", json!({ "date": date })),
        ("mood_summary", json!({ "period": "week" })),
    ] {
        let (err, v) = tool(h, k, name, args).await;
        assert!(!err, "{name}: {v}");
        out += &v.to_string();
    }
    out
}

#[tokio::test]
async fn hidden_fields_cover_events() {
    let h = harness().await;
    let s = user(&h).await;
    let today = days_ago(0);
    for ev in [
        json!({ "text": "event-text", "emotions": ["event-emotion"], "activities": ["event-activity"], "sentiment": "mixed" }),
        json!({ "kind": "journal", "text": "journal-text", "emotions": ["journal-emotion"] }),
        json!({ "kind": "feeling", "text": "feeling-text", "emotions": ["feeling-emotion"] }),
    ] {
        add(&h, &s, &today, ev).await;
    }
    let all = [
        "event-text",
        "event-emotion",
        "event-activity",
        "journal-text",
        "journal-emotion",
        "feeling-text",
        "feeling-emotion",
    ];
    for (hidden, gone) in [
        (json!([]), &[][..]),
        (json!(["highlight"]), &all[..3]),
        (json!(["activities"]), &all[2..3]),
        (json!(["journal"]), &all[3..6]),
        (
            json!(["emotions"]),
            &[
                "event-emotion",
                "journal-emotion",
                "feeling-text",
                "feeling-emotion",
            ][..],
        ),
        (json!(["highlight", "emotions", "journal"]), &all[..]),
    ] {
        let k = key_with(&h, &s, json!({ "hidden": hidden })).await;
        let text = all_reads(&h, &k, &today).await;
        for w in all {
            assert_eq!(
                text.contains(w),
                !gone.contains(&w),
                "{w} with {hidden} hidden"
            );
        }
    }
}

#[tokio::test]
async fn keys_cannot_write_events_past_their_limits() {
    let h = harness().await;
    let s = user(&h).await;
    let today = days_ago(0);
    let path = format!("/api/entries/{today}/events");
    let e = add(
        &h,
        &s,
        &today,
        json!({ "text": "mine", "emotions": ["calm"], "sentiment": "good" }),
    )
    .await;
    let one = format!("{path}/{}", e["events"][0]["id"].as_str().unwrap());

    // Read-only keys: nothing, over REST or MCP.
    let ro = key_with(&h, &s, json!({})).await;
    for (method, path) in [("POST", &path), ("PUT", &one), ("DELETE", &one)] {
        let r = send_json(&h, method, path, bearer(&ro), json!({ "text": "x" })).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{method}");
    }
    let r = send_json(
        &h,
        "PATCH",
        &format!("/api/entries/{today}"),
        bearer(&ro),
        json!({ "mood": 1 }),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    for (name, args) in [
        ("add_event", json!({ "text": "x" })),
        ("add_journal_note", json!({ "text": "x" })),
        ("log_entry", json!({ "mood": 1 })),
    ] {
        let (err, _) = tool(&h, &ro, name, args).await;
        assert!(err, "{name}");
    }
    assert_eq!(day(&h, &s, &today).await["events"], e["events"]);

    // One that can't see emotions can't give them, and editing keeps them.
    let k = key_with(&h, &s, json!({ "write": true, "hidden": ["emotions"] })).await;
    let r = send_json(&h, "PUT", &one, bearer(&k), json!({ "text": "edited" })).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["events"][0]["emotions"], json!([]));
    let e = day(&h, &s, &today).await;
    assert_eq!(e["events"][0]["text"], "edited");
    assert_eq!(e["events"][0]["emotions"], json!(["calm"]));
    for ev in [
        json!({ "text": "x", "emotions": ["sad"] }),
        json!({ "kind": "feeling", "text": "x" }),
    ] {
        let r = send_json(&h, "POST", &path, bearer(&k), ev).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
    }
    assert_eq!(delete(&h, bearer(&k), &one).await, StatusCode::FORBIDDEN);
    let list = rpc(&h, &k, "tools/list", json!({})).await.body.to_string();
    assert!(list.contains("add_event") && !list.contains("\"emotions\""));

    // One that can't see events at all can't change them either.
    let k = key_with(&h, &s, json!({ "write": true, "hidden": ["highlight"] })).await;
    let r = send_json(
        &h,
        "PUT",
        &one,
        bearer(&k),
        json!({ "kind": "journal", "text": "x" }),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // Nor before the history window.
    let k = key_with(&h, &s, json!({ "write": true, "history_days": 7 })).await;
    let (err, _) = tool(
        &h,
        &k,
        "add_event",
        json!({ "date": days_ago(7), "text": "x" }),
    )
    .await;
    assert!(err);
}

#[tokio::test]
async fn mcp_adds_every_kind() {
    let h = harness().await;
    let s = user(&h).await;
    let k = rw_key(&h, &s).await;
    let (err, v) = tool(
        &h,
        &k,
        "add_event",
        json!({ "text": "Called Sam", "sentiment": "good" }),
    )
    .await;
    assert!(!err, "{v}");
    assert_eq!(v["saved"]["date"], json!(Day::today().to_string()));
    assert!(v["saved"]["event"]["time"].is_string(), "now, for today");
    let (err, v) = tool(
        &h,
        &k,
        "add_event",
        json!({ "kind": "feeling", "emotions": ["calm"], "date": days_ago(1) }),
    )
    .await;
    assert!(!err, "{v}");
    assert!(
        v["saved"]["event"]["time"].is_null(),
        "unknown for other days"
    );
    let (err, v) = tool(&h, &k, "add_journal_note", json!({ "text": "Quiet day" })).await;
    assert!(!err, "{v}");

    let (_, ctx) = tool(&h, &k, "get_context", json!({})).await;
    let kinds: Vec<&Value> = ctx["last_7_days"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|d| d["events"].as_array().unwrap())
        .map(|e| &e["kind"])
        .collect();
    assert_eq!(kinds, ["feeling", "event", "journal"]);

    // The activity log keeps the names of the fields, never their contents.
    let keys = h.get("/api/keys", Some(&s)).await.body;
    let path = format!("/api/keys/{}/activity", keys[0]["id"].as_str().unwrap());
    let log = h.get(&path, Some(&s)).await.body;
    let first = log["calls"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(first["detail"]["fields"], json!(["sentiment", "text"]));
    assert!(!log.to_string().contains("Called Sam"));
}
