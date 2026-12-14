//! Diary entries: one per day, each sealed with its owner's data key
//! (`vault.rs`), so they can only be read while that user is unlocked.

use axum::{
    Json,
    extract::{Path, Query, State},
};
use chrono::{Duration, Local, NaiveDate};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    AppState,
    auth::AuthUser,
    db::EntryRow,
    error::{AppError, AppResult},
    keys::Permissions,
    stats::{self, Summary},
    vault::{self, UserKey},
};

const MAX_TEXT: usize = 20_000;
const MAX_SHORT: usize = 2_000;
const MAX_TAGS: usize = 40;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Sentiment {
    Positive,
    #[default]
    Neutral,
    Negative,
}

/// What a user records about their day. Everything here is encrypted at rest.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct EntryData {
    /// Overall mood, 1 (rough) – 5 (great).
    pub mood: u8,
    /// 1–10 scales; `None` when skipped.
    pub happiness: Option<u8>,
    pub stress: Option<u8>,
    pub energy: Option<u8>,
    pub anxiety: Option<u8>,
    pub sleep_hours: Option<f32>,
    pub sleep_quality: Option<u8>,
    pub emotions: Vec<String>,
    pub activities: Vec<String>,
    /// "Did something particular happen?"
    pub highlight: Option<String>,
    pub highlight_sentiment: Option<Sentiment>,
    pub gratitude: Option<String>,
    pub journal: Option<String>,
}

impl EntryData {
    pub fn validate(mut self) -> AppResult<Self> {
        if !(1..=5).contains(&self.mood) {
            return Err(AppError::BadRequest("mood must be between 1 and 5".into()));
        }
        for (name, v) in [
            ("happiness", self.happiness),
            ("stress", self.stress),
            ("energy", self.energy),
            ("anxiety", self.anxiety),
            ("sleep_quality", self.sleep_quality),
        ] {
            if let Some(v) = v
                && !(1..=10).contains(&v)
            {
                return Err(AppError::BadRequest(format!(
                    "{name} must be between 1 and 10"
                )));
            }
        }
        if let Some(h) = self.sleep_hours
            && (!(0.0..=24.0).contains(&h) || h.is_nan())
        {
            return Err(AppError::BadRequest(
                "sleep_hours must be between 0 and 24".into(),
            ));
        }
        self.emotions = clean_tags(self.emotions)?;
        self.activities = clean_tags(self.activities)?;
        self.highlight = clean_text(self.highlight, MAX_SHORT, "highlight")?;
        self.gratitude = clean_text(self.gratitude, MAX_SHORT, "gratitude")?;
        self.journal = clean_text(self.journal, MAX_TEXT, "journal")?;
        if self.highlight.is_none() {
            self.highlight_sentiment = None;
        }
        Ok(self)
    }
}

fn clean_tags(tags: Vec<String>) -> AppResult<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for t in tags {
        let t = t.trim().to_lowercase();
        if t.is_empty() {
            continue;
        }
        if t.chars().count() > 40 {
            return Err(AppError::BadRequest(
                "tags must be 40 characters or fewer".into(),
            ));
        }
        if !out.contains(&t) {
            out.push(t);
        }
    }
    if out.len() > MAX_TAGS {
        return Err(AppError::BadRequest(format!("at most {MAX_TAGS} tags")));
    }
    Ok(out)
}

fn clean_text(s: Option<String>, max: usize, field: &str) -> AppResult<Option<String>> {
    match s.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        Some(s) if s.chars().count() > max => Err(AppError::BadRequest(format!(
            "{field} is too long (max {max} characters)"
        ))),
        other => Ok(other),
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Entry {
    pub date: String,
    #[serde(flatten)]
    pub data: EntryData,
    pub created_at: i64,
    pub updated_at: i64,
}

pub fn parse_day(s: &str) -> AppResult<NaiveDate> {
    NaiveDate::parse_from_str(s, "%Y-%m-%d")
        .map_err(|_| AppError::BadRequest(format!("'{s}' is not a date (expected YYYY-MM-DD)")))
}

pub(crate) fn entry_aad(user_id: &str, day: &str) -> String {
    format!("entry:{user_id}:{day}")
}

/// Entries are sealed with the user's own data key, never the server key.
fn open(key: &UserKey, user_id: &str, row: EntryRow) -> AppResult<Entry> {
    let data: EntryData = key
        .cipher
        .decrypt_json(&entry_aad(user_id, &row.day), &row.data)?;
    Ok(Entry {
        date: row.day,
        data,
        created_at: row.created_at,
        updated_at: row.updated_at,
    })
}

// ---- service functions (shared by REST and MCP) ----
//
// Each takes the caller, and applies its permissions (`keys.rs`): days before
// its history window don't exist for it, fields it may not see are empty, and
// a write can't touch either.

/// Today on the server, which history windows count from (never the client's
/// idea of today, which it could move).
fn server_today() -> NaiveDate {
    Local::now().date_naive()
}

/// What the caller may see of a stored entry.
fn shown(perms: &Permissions, mut e: Entry) -> Entry {
    e.data = perms.redact(e.data);
    e
}

pub async fn load_range(
    state: &AppState,
    auth: &AuthUser,
    from: NaiveDate,
    to: NaiveDate,
) -> AppResult<Vec<Entry>> {
    let perms = auth.permissions();
    let key = vault::key_for(state, &auth.user_id).await?;
    let from = perms.since(server_today()).map_or(from, |s| from.max(s));
    if from > to {
        return Ok(Vec::new());
    }
    let rows = state
        .db
        .list_entries(&auth.user_id, &from.to_string(), &to.to_string())
        .await?;
    rows.into_iter()
        .map(|r| Ok(shown(&perms, open(&key, &auth.user_id, r)?)))
        .collect()
}

/// The whole stored entry, whatever the caller may see. Never return it.
async fn load_stored(state: &AppState, user_id: &str, day: NaiveDate) -> AppResult<Option<Entry>> {
    let key = vault::key_for(state, user_id).await?;
    match state.db.get_entry(user_id, &day.to_string()).await? {
        Some(r) => Ok(Some(open(&key, user_id, r)?)),
        None => Ok(None),
    }
}

pub async fn load_one(
    state: &AppState,
    auth: &AuthUser,
    day: NaiveDate,
) -> AppResult<Option<Entry>> {
    let perms = auth.permissions();
    let stored = load_stored(state, &auth.user_id, day).await?;
    if !perms.sees_day(day, server_today()) {
        return Ok(None);
    }
    Ok(stored.map(|e| shown(&perms, e)))
}

/// Refuse a change to a day the caller can't see.
fn check_day(perms: &Permissions, day: NaiveDate) -> AppResult<()> {
    if perms.sees_day(day, server_today()) {
        return Ok(());
    }
    Err(AppError::Forbidden(format!(
        "This API key may only change the last {} days.",
        perms.history_days.unwrap_or(0)
    )))
}

/// Create or replace a day. Fields the caller may not see keep what's stored:
/// giving one is refused, and leaving it out doesn't clear it.
pub async fn save(
    state: &AppState,
    auth: &AuthUser,
    day: NaiveDate,
    mut data: EntryData,
) -> AppResult<Entry> {
    auth.require_write()?;
    let perms = auth.permissions();
    check_day(&perms, day)?;
    if let Some(f) = perms.hidden.iter().find(|f| f.is_set(&data)) {
        return Err(AppError::Forbidden(format!(
            "This API key may not change {}.",
            f.properties().join(", ")
        )));
    }
    // A reset can't slip in between reading the key and writing with it: the
    // entry would be unreadable, and setting up again would trip over it.
    let turn = state.keyring.transition(&auth.user_id).await;
    if !perms.hidden.is_empty()
        && let Some(stored) = load_stored(state, &auth.user_id, day).await?
    {
        for f in &perms.hidden {
            f.copy(&stored.data, &mut data);
        }
    }
    let data = data.validate()?;
    let key = day.to_string();
    let sealed = vault::key_for(state, &auth.user_id)
        .await?
        .cipher
        .encrypt_json(&entry_aad(&auth.user_id, &key), &data)?;
    state.db.upsert_entry(&auth.user_id, &key, sealed).await?;
    drop(turn);
    load_one(state, auth, day).await?.ok_or(AppError::NotFound)
}

/// Delete a day. A key that can't see all of it can't delete it.
pub async fn remove(state: &AppState, auth: &AuthUser, day: NaiveDate) -> AppResult<()> {
    auth.require_write()?;
    let perms = auth.permissions();
    check_day(&perms, day)?;
    if !perms.hidden.is_empty() {
        return Err(AppError::Forbidden(
            "This API key can't see every field, so it can't delete entries.".into(),
        ));
    }
    vault::key_for(state, &auth.user_id).await?;
    if !state
        .db
        .delete_entry(&auth.user_id, &day.to_string())
        .await?
    {
        return Err(AppError::NotFound);
    }
    Ok(())
}

/// Every logged day the caller may see, oldest first.
pub async fn logged_days(state: &AppState, auth: &AuthUser) -> AppResult<Vec<String>> {
    vault::key_for(state, &auth.user_id).await?;
    let mut days = state.db.entry_days(&auth.user_id).await?;
    if let Some(since) = auth.permissions().since(server_today()) {
        let since = since.to_string();
        days.retain(|d| *d >= since);
    }
    Ok(days)
}

pub async fn summarize(
    state: &AppState,
    auth: &AuthUser,
    from: NaiveDate,
    to: NaiveDate,
    today: NaiveDate,
) -> AppResult<Summary> {
    let perms = auth.permissions();
    let from = match perms.since(server_today()) {
        Some(since) if since > to => {
            return Err(AppError::Forbidden(format!(
                "This API key may only read the last {} days.",
                perms.history_days.unwrap_or(0)
            )));
        }
        Some(since) => from.max(since),
        None => from,
    };
    let entries = load_range(state, auth, from, to).await?;
    let days = logged_days(state, auth).await?;
    Ok(stats::summarize(&entries, from, to, &days, today))
}

/// Resolve an optional `[from, to]` with sensible defaults (last 30 days).
pub fn resolve_range(
    from: Option<&str>,
    to: Option<&str>,
    today: NaiveDate,
) -> AppResult<(NaiveDate, NaiveDate)> {
    let to = match to {
        Some(s) => parse_day(s)?,
        None => today,
    };
    let from = match from {
        Some(s) => parse_day(s)?,
        None => to - Duration::days(29),
    };
    if from > to {
        return Err(AppError::BadRequest(
            "'from' must be on or before 'to'".into(),
        ));
    }
    if (to - from).num_days() > 3700 {
        return Err(AppError::BadRequest(
            "range is limited to about 10 years".into(),
        ));
    }
    Ok((from, to))
}

pub fn today_or(s: Option<&str>) -> AppResult<NaiveDate> {
    match s {
        Some(s) => parse_day(s),
        None => Ok(Local::now().date_naive()),
    }
}

// ---- REST handlers ----

#[derive(Deserialize)]
pub struct RangeQuery {
    from: Option<String>,
    to: Option<String>,
    /// The client's local "today", so streaks follow the user's timezone.
    today: Option<String>,
}

pub async fn list(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(q): Query<RangeQuery>,
) -> AppResult<Json<Vec<Entry>>> {
    let today = today_or(q.today.as_deref())?;
    let (from, to) = resolve_range(q.from.as_deref(), q.to.as_deref(), today)?;
    Ok(Json(load_range(&state, &auth, from, to).await?))
}

pub async fn get(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(day): Path<String>,
) -> AppResult<Json<Entry>> {
    let day = parse_day(&day)?;
    load_one(&state, &auth, day)
        .await?
        .map(Json)
        .ok_or(AppError::NotFound)
}

pub async fn put(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(day): Path<String>,
    Json(data): Json<EntryData>,
) -> AppResult<Json<Entry>> {
    let day = parse_day(&day)?;
    Ok(Json(save(&state, &auth, day, data).await?))
}

pub async fn delete(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(day): Path<String>,
) -> AppResult<Json<Value>> {
    let day = parse_day(&day)?;
    remove(&state, &auth, day).await?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn days(State(state): State<AppState>, auth: AuthUser) -> AppResult<Json<Vec<String>>> {
    Ok(Json(logged_days(&state, &auth).await?))
}

pub async fn summary(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(q): Query<RangeQuery>,
) -> AppResult<Json<Summary>> {
    let today = today_or(q.today.as_deref())?;
    let (from, to) = resolve_range(q.from.as_deref(), q.to.as_deref(), today)?;
    Ok(Json(summarize(&state, &auth, from, to, today).await?))
}

pub async fn export(State(state): State<AppState>, auth: AuthUser) -> AppResult<Json<Value>> {
    auth.require_session()?;
    let from = NaiveDate::from_ymd_opt(1900, 1, 1).unwrap();
    let to = NaiveDate::from_ymd_opt(9999, 12, 31).unwrap();
    let entries = load_range(&state, &auth, from, to).await?;
    Ok(Json(json!({
        "app": "tidemark",
        "exported_at": chrono::Utc::now().to_rfc3339(),
        "entries": entries,
    })))
}
