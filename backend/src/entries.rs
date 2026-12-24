//! Diary entries: one row per day, each sealed with its owner's data key
//! (`vault.rs`), so they can only be read while that user is unlocked.
//!
//! A day holds any number of events (`Event`) and some optional fields about
//! the day as a whole. Events live inside the day's sealed blob, so neither
//! how many there are nor their times show in the database. They are only
//! added, changed and removed one at a time: saving the day's own fields never
//! touches them.

use axum::{
    Json,
    extract::{Path, Query, State},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};

use uuid::Uuid;

use crate::{
    AppState,
    auth::AuthUser,
    day::{self, Day},
    db::EntryRow,
    error::{AppError, AppResult},
    keys::{Field, Permissions},
    stats::{self, Summary},
    vault::{self, UserKey},
};

const MAX_TEXT: usize = 20_000;
const MAX_SHORT: usize = 2_000;
const MAX_TAGS: usize = 40;
/// Events in one day.
const MAX_EVENTS: usize = 200;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Sentiment {
    Positive,
    #[default]
    Neutral,
    Negative,
}

/// What kind of note an [`Event`] is.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// Something that happened.
    #[default]
    Event,
    /// Free writing about an ordinary day.
    Journal,
    /// An emotion without an event.
    Feeling,
}

impl Kind {
    pub const ALL: [Kind; 3] = [Kind::Event, Kind::Journal, Kind::Feeling];

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Event => "event",
            Kind::Journal => "journal",
            Kind::Feeling => "feeling",
        }
    }
}

/// How an event felt.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Feel {
    Good,
    Bad,
    Mixed,
}

/// One thing noted during a day.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Event {
    /// Given by the server.
    pub id: String,
    pub kind: Kind,
    /// Local wall-clock time (`HH:MM`), if known.
    pub time: Option<String>,
    /// Required, except for a feeling that names an emotion.
    pub text: Option<String>,
    pub emotions: Vec<String>,
    pub activities: Vec<String>,
    pub sentiment: Option<Feel>,
}

impl Event {
    fn validate(mut self) -> AppResult<Self> {
        self.text = clean_text(self.text, MAX_TEXT, "text")?;
        self.emotions = clean_tags(self.emotions)?;
        self.activities = clean_tags(self.activities)?;
        self.time = self.time.filter(|t| !t.is_empty());
        if let Some(t) = &self.time
            && !is_time(t)
        {
            return Err(AppError::BadRequest(
                "time must be HH:MM, from 00:00 to 23:59".into(),
            ));
        }
        if self.text.is_none() && !(self.kind == Kind::Feeling && !self.emotions.is_empty()) {
            return Err(AppError::BadRequest(
                match self.kind {
                    Kind::Feeling => "a feeling needs an emotion or some text",
                    Kind::Event | Kind::Journal => "text is required",
                }
                .into(),
            ));
        }
        Ok(self)
    }
}

fn is_time(t: &str) -> bool {
    let b = t.as_bytes();
    b.len() == 5
        && b[2] == b':'
        && [0, 1, 3, 4].iter().all(|&i| b[i].is_ascii_digit())
        && &b[..2] < b"24".as_slice()
        && b[3] < b'6'
}

/// What a user records about their day. Everything here is encrypted at rest.
/// All of it is optional: a day may hold just one event.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct EntryData {
    /// Overall mood, 1 (rough) – 5 (great).
    pub mood: Option<u8>,
    /// Sorted by time, those without one first.
    pub events: Vec<Event>,
    /// 1–10 scales, which the app only offers on days that already have them.
    pub happiness: Option<u8>,
    pub stress: Option<u8>,
    pub energy: Option<u8>,
    pub anxiety: Option<u8>,
    pub sleep_hours: Option<f32>,
    pub sleep_quality: Option<u8>,
    pub emotions: Vec<String>,
    pub activities: Vec<String>,
    /// The day's one notable event, from before days had `events`.
    pub highlight: Option<String>,
    pub highlight_sentiment: Option<Sentiment>,
    pub gratitude: Option<String>,
    pub journal: Option<String>,
}

impl EntryData {
    pub fn validate(mut self) -> AppResult<Self> {
        if self.mood.is_some_and(|m| !(1..=5).contains(&m)) {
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

    /// Whether nothing at all is recorded.
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// The JSON that gets sealed. A missing mood is left out rather than
    /// written as `null`: versions from before it was optional can't read a
    /// `null`, and one such day would make them fail on every range with it.
    fn to_stored(&self) -> AppResult<Value> {
        let mut v = serde_json::to_value(self).map_err(|e| AppError::Internal(e.into()))?;
        if self.mood.is_none()
            && let Some(o) = v.as_object_mut()
        {
            o.remove("mood");
        }
        Ok(v)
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

/// Read an [`EntryData`] or [`Event`] a client sent. The error names the field
/// that doesn't fit, never its value, which serde's own message quotes: it
/// ends up in the key's activity log.
pub fn from_client<T: DeserializeOwned>(fields: &Value) -> AppResult<T> {
    T::deserialize(fields).map_err(|_| {
        let wrong = fields
            .as_object()
            .into_iter()
            .flatten()
            .find(|(k, v)| T::deserialize(&json!({ k.as_str(): v })).is_err());
        AppError::BadRequest(match wrong {
            Some((k, _)) => format!("'{k}' has the wrong type or an unknown value"),
            None => "expected an object with an entry's fields".into(),
        })
    })
}

pub fn parse_day(s: &str) -> AppResult<Day> {
    Day::parse(s)
        .ok_or_else(|| AppError::BadRequest(format!("'{s}' is not a date (expected YYYY-MM-DD)")))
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
fn server_today() -> Day {
    Day::today()
}

/// What the caller may see of a stored entry.
fn shown(perms: &Permissions, mut e: Entry) -> Entry {
    e.data = perms.redact(e.data);
    e
}

pub async fn load_range(
    state: &AppState,
    auth: &AuthUser,
    from: Day,
    to: Day,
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
async fn load_stored(state: &AppState, user_id: &str, day: Day) -> AppResult<Option<Entry>> {
    let key = vault::key_for(state, user_id).await?;
    match state.db.get_entry(user_id, &day.to_string()).await? {
        Some(r) => Ok(Some(open(&key, user_id, r)?)),
        None => Ok(None),
    }
}

pub async fn load_one(state: &AppState, auth: &AuthUser, day: Day) -> AppResult<Option<Entry>> {
    let perms = auth.permissions();
    let stored = load_stored(state, &auth.user_id, day).await?;
    if !perms.sees_day(day, server_today()) {
        return Ok(None);
    }
    Ok(stored.map(|e| shown(&perms, e)))
}

/// Refuse a change to a day the caller can't see.
fn check_day(perms: &Permissions, day: Day) -> AppResult<()> {
    if perms.sees_day(day, server_today()) {
        return Ok(());
    }
    Err(AppError::Forbidden(format!(
        "This API key may only change the last {} days.",
        perms.history_days.unwrap_or(0)
    )))
}

/// Seal and store a day, or drop its row if nothing is left in it. The caller
/// holds the user's transition lock, from before it read the day.
async fn store(
    state: &AppState,
    auth: &AuthUser,
    day: Day,
    data: EntryData,
) -> AppResult<Option<Entry>> {
    let key = vault::key_for(state, &auth.user_id).await?;
    let date = day.to_string();
    if data.is_empty() {
        state.db.delete_entry(&auth.user_id, &date).await?;
        return Ok(None);
    }
    let sealed = key
        .cipher
        .encrypt_json(&entry_aad(&auth.user_id, &date), &data.to_stored()?)?;
    state.db.upsert_entry(&auth.user_id, &date, sealed).await?;
    load_one(state, auth, day).await
}

fn forbid_change(what: &str) -> AppError {
    AppError::Forbidden(format!("This API key may not change {what}."))
}

/// Create or replace a day's own fields. Fields the caller may not see keep
/// what's stored: giving one is refused, and leaving it out doesn't clear it.
/// The day's events always stay.
pub async fn save(
    state: &AppState,
    auth: &AuthUser,
    day: Day,
    mut data: EntryData,
) -> AppResult<Entry> {
    auth.require_write()?;
    let perms = auth.permissions();
    check_day(&perms, day)?;
    if let Some(f) = perms.hidden.iter().find(|f| f.is_set(&data)) {
        return Err(forbid_change(&f.properties().join(", ")));
    }
    // A reset can't slip in between reading the key and writing with it: the
    // entry would be unreadable, and setting up again would trip over it. Nor
    // can another write, which this one would undo.
    let _turn = state.keyring.transition(&auth.user_id).await;
    let stored = load_stored(state, &auth.user_id, day)
        .await?
        .map(|e| e.data)
        .unwrap_or_default();
    // Sending back what was read is fine; changes to events would be lost.
    if !data.events.is_empty() && data.events != perms.redact(stored.clone()).events {
        return Err(AppError::BadRequest(
            "events can't be changed here; use /api/entries/{date}/events".into(),
        ));
    }
    for f in &perms.hidden {
        f.copy_day(&stored, &mut data);
    }
    data.events = stored.events;
    let data = data.validate()?;
    if data.is_empty() {
        return Err(AppError::BadRequest("the entry is empty".into()));
    }
    store(state, auth, day, data)
        .await?
        .ok_or(AppError::NotFound)
}

/// Change only the given fields of a day, creating it if needed; `null`
/// clears one. Returns `None` if that leaves the day empty.
pub async fn update(
    state: &AppState,
    auth: &AuthUser,
    day: Day,
    changes: Map<String, Value>,
) -> AppResult<Option<Entry>> {
    auth.require_write()?;
    let perms = auth.permissions();
    check_day(&perms, day)?;
    for k in changes.keys() {
        if perms
            .hidden
            .iter()
            .any(|f| f.properties().contains(&k.as_str()))
        {
            return Err(forbid_change(k));
        }
        if k != "mood"
            && !Field::ALL
                .iter()
                .any(|f| f.properties().contains(&k.as_str()))
        {
            return Err(AppError::BadRequest(format!("unknown field '{k}'")));
        }
    }
    let _turn = state.keyring.transition(&auth.user_id).await;
    let stored = load_stored(state, &auth.user_id, day)
        .await?
        .map(|e| e.data)
        .unwrap_or_default();
    let mut merged = stored.to_stored()?;
    if let Some(o) = merged.as_object_mut() {
        for (k, v) in changes {
            if v.is_null() {
                o.remove(&k);
            } else {
                o.insert(k, v);
            }
        }
    }
    let data: EntryData = from_client(&merged)?;
    store(state, auth, day, data.validate()?).await
}

/// Refuse an event with a part the caller may not see.
fn check_event(perms: &Permissions, ev: &Event) -> AppResult<()> {
    match perms.hidden.iter().find(|f| f.in_event(ev)) {
        Some(f) => Err(forbid_change(f.describe())),
        None => Ok(()),
    }
}

/// Add an event to a day, creating the day if needed. Returns the day and the
/// event, as the caller may see them.
pub async fn add_event(
    state: &AppState,
    auth: &AuthUser,
    day: Day,
    ev: Event,
) -> AppResult<(Entry, Event)> {
    auth.require_write()?;
    let perms = auth.permissions();
    check_day(&perms, day)?;
    let mut ev = ev.validate()?;
    check_event(&perms, &ev)?;
    ev.id = Uuid::new_v4().to_string();
    let _turn = state.keyring.transition(&auth.user_id).await;
    let mut data = load_stored(state, &auth.user_id, day)
        .await?
        .map(|e| e.data)
        .unwrap_or_default();
    if data.events.len() >= MAX_EVENTS {
        return Err(AppError::BadRequest(format!(
            "at most {MAX_EVENTS} events a day"
        )));
    }
    data.events.push(ev.clone());
    data.events.sort_by(|a, b| a.time.cmp(&b.time));
    let entry = store(state, auth, day, data)
        .await?
        .ok_or(AppError::NotFound)?;
    Ok((entry, ev))
}

/// Replace one event. Parts the caller may not see stay as they are.
pub async fn edit_event(
    state: &AppState,
    auth: &AuthUser,
    day: Day,
    id: &str,
    mut ev: Event,
) -> AppResult<Entry> {
    auth.require_write()?;
    let perms = auth.permissions();
    check_day(&perms, day)?;
    check_event(&perms, &ev)?;
    let _turn = state.keyring.transition(&auth.user_id).await;
    let mut data = load_stored(state, &auth.user_id, day)
        .await?
        .ok_or(AppError::NotFound)?
        .data;
    let old = data
        .events
        .iter_mut()
        .find(|e| e.id == id && !perms.hides_kind(e.kind))
        .ok_or(AppError::NotFound)?;
    if perms.hides(Field::Emotions) {
        ev.emotions = old.emotions.clone();
    }
    if perms.hides(Field::Activities) {
        ev.activities = old.activities.clone();
    }
    if perms.hides(Field::Highlight) {
        ev.sentiment = old.sentiment;
    }
    if perms.hides(Field::Journal) && old.kind == Kind::Feeling {
        ev.kind = Kind::Feeling;
        ev.text = old.text.clone();
    }
    ev.id = old.id.clone();
    *old = ev.validate()?;
    data.events.sort_by(|a, b| a.time.cmp(&b.time));
    store(state, auth, day, data)
        .await?
        .ok_or(AppError::NotFound)
}

/// Delete one event, under the same rule as [`remove`]. Returns `None` if
/// nothing else was recorded that day.
pub async fn remove_event(
    state: &AppState,
    auth: &AuthUser,
    day: Day,
    id: &str,
) -> AppResult<Option<Entry>> {
    check_delete(auth, day)?;
    let _turn = state.keyring.transition(&auth.user_id).await;
    let mut data = load_stored(state, &auth.user_id, day)
        .await?
        .ok_or(AppError::NotFound)?
        .data;
    let before = data.events.len();
    data.events.retain(|e| e.id != id);
    if data.events.len() == before {
        return Err(AppError::NotFound);
    }
    store(state, auth, day, data).await
}

fn check_delete(auth: &AuthUser, day: Day) -> AppResult<()> {
    auth.require_write()?;
    let perms = auth.permissions();
    check_day(&perms, day)?;
    if !perms.hidden.is_empty() {
        return Err(AppError::Forbidden(
            "This API key can't see every field, so it can't delete entries.".into(),
        ));
    }
    Ok(())
}

/// Delete a day. A key that can't see all of it can't delete it.
pub async fn remove(state: &AppState, auth: &AuthUser, day: Day) -> AppResult<()> {
    check_delete(auth, day)?;
    // Not between another write's read and store, which would bring it back.
    let _turn = state.keyring.transition(&auth.user_id).await;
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
    from: Day,
    to: Day,
    today: Day,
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
pub fn resolve_range(from: Option<&str>, to: Option<&str>, today: Day) -> AppResult<(Day, Day)> {
    let to = match to {
        Some(s) => parse_day(s)?,
        None => today,
    };
    let from = match from {
        Some(s) => parse_day(s)?,
        None => to.minus_days(29),
    };
    if from > to {
        return Err(AppError::BadRequest(
            "'from' must be on or before 'to'".into(),
        ));
    }
    if to.days_since(from) > 3700 {
        return Err(AppError::BadRequest(
            "range is limited to about 10 years".into(),
        ));
    }
    Ok((from, to))
}

pub fn today_or(s: Option<&str>) -> AppResult<Day> {
    match s {
        Some(s) => parse_day(s),
        None => Ok(Day::today()),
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

pub async fn patch(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(day): Path<String>,
    Json(changes): Json<Map<String, Value>>,
) -> AppResult<Json<Option<Entry>>> {
    let day = parse_day(&day)?;
    Ok(Json(update(&state, &auth, day, changes).await?))
}

pub async fn post_event(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(day): Path<String>,
    Json(ev): Json<Event>,
) -> AppResult<Json<Entry>> {
    let day = parse_day(&day)?;
    Ok(Json(add_event(&state, &auth, day, ev).await?.0))
}

pub async fn put_event(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((day, id)): Path<(String, String)>,
    Json(ev): Json<Event>,
) -> AppResult<Json<Entry>> {
    let day = parse_day(&day)?;
    Ok(Json(edit_event(&state, &auth, day, &id, ev).await?))
}

pub async fn delete_event(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((day, id)): Path<(String, String)>,
) -> AppResult<Json<Option<Entry>>> {
    let day = parse_day(&day)?;
    Ok(Json(remove_event(&state, &auth, day, &id).await?))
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
    let from = Day::from_ymd(1900, 1, 1).unwrap();
    let to = Day::from_ymd(9999, 12, 31).unwrap();
    let entries = load_range(&state, &auth, from, to).await?;
    Ok(Json(json!({
        "app": "tidemark",
        "exported_at": day::now_rfc3339(),
        "entries": entries,
    })))
}
