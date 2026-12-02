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

pub async fn load_range(
    state: &AppState,
    user_id: &str,
    from: NaiveDate,
    to: NaiveDate,
) -> AppResult<Vec<Entry>> {
    let key = vault::key_for(state, user_id).await?;
    let rows = state
        .db
        .list_entries(user_id, &from.to_string(), &to.to_string())
        .await?;
    rows.into_iter().map(|r| open(&key, user_id, r)).collect()
}

pub async fn load_one(state: &AppState, user_id: &str, day: NaiveDate) -> AppResult<Option<Entry>> {
    let key = vault::key_for(state, user_id).await?;
    match state.db.get_entry(user_id, &day.to_string()).await? {
        Some(r) => Ok(Some(open(&key, user_id, r)?)),
        None => Ok(None),
    }
}

pub async fn save(
    state: &AppState,
    user_id: &str,
    day: NaiveDate,
    data: EntryData,
) -> AppResult<Entry> {
    let data = data.validate()?;
    let key = day.to_string();
    let sealed = vault::key_for(state, user_id)
        .await?
        .cipher
        .encrypt_json(&entry_aad(user_id, &key), &data)?;
    state.db.upsert_entry(user_id, &key, sealed).await?;
    load_one(state, user_id, day)
        .await?
        .ok_or(AppError::NotFound)
}

pub async fn summarize(
    state: &AppState,
    user_id: &str,
    from: NaiveDate,
    to: NaiveDate,
    today: NaiveDate,
) -> AppResult<Summary> {
    let entries = load_range(state, user_id, from, to).await?;
    let days = state.db.entry_days(user_id).await?;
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
    Ok(Json(load_range(&state, &auth.user_id, from, to).await?))
}

pub async fn get(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(day): Path<String>,
) -> AppResult<Json<Entry>> {
    let day = parse_day(&day)?;
    load_one(&state, &auth.user_id, day)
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
    auth.require_write()?;
    let day = parse_day(&day)?;
    Ok(Json(save(&state, &auth.user_id, day, data).await?))
}

pub async fn delete(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(day): Path<String>,
) -> AppResult<Json<Value>> {
    auth.require_write()?;
    let day = parse_day(&day)?;
    vault::key_for(&state, &auth.user_id).await?;
    if !state
        .db
        .delete_entry(&auth.user_id, &day.to_string())
        .await?
    {
        return Err(AppError::NotFound);
    }
    Ok(Json(json!({ "ok": true })))
}

pub async fn days(State(state): State<AppState>, auth: AuthUser) -> AppResult<Json<Vec<String>>> {
    vault::key_for(&state, &auth.user_id).await?;
    Ok(Json(state.db.entry_days(&auth.user_id).await?))
}

pub async fn summary(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(q): Query<RangeQuery>,
) -> AppResult<Json<Summary>> {
    let today = today_or(q.today.as_deref())?;
    let (from, to) = resolve_range(q.from.as_deref(), q.to.as_deref(), today)?;
    Ok(Json(
        summarize(&state, &auth.user_id, from, to, today).await?,
    ))
}

pub async fn export(State(state): State<AppState>, auth: AuthUser) -> AppResult<Json<Value>> {
    auth.require_session()?;
    let from = NaiveDate::from_ymd_opt(1900, 1, 1).unwrap();
    let to = NaiveDate::from_ymd_opt(9999, 12, 31).unwrap();
    let entries = load_range(&state, &auth.user_id, from, to).await?;
    Ok(Json(json!({
        "app": "tidemark",
        "exported_at": chrono::Utc::now().to_rfc3339(),
        "entries": entries,
    })))
}
