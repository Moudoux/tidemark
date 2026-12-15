//! API keys (for MCP and the REST API) and what each one may do.
//!
//! A key is shown once, when it is made; only its SHA-256 is stored. Every
//! new key expires (at most [`MAX_DAYS`] out) and has its own
//! [`Permissions`]: whether it may write, which fields of an entry it may
//! see, and how far back it may look. The same rules apply over MCP and REST,
//! because they're enforced in `entries.rs`, which both go through.

use axum::{
    Json,
    extract::{Path, State},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    AppState,
    auth::{API_KEY_PREFIX, AuthUser, clean_name},
    crypto::{self, sha256_hex},
    day::Day,
    db::{self, ApiKeyRow},
    entries::{EntryData, Event, Kind},
    error::{AppError, AppResult},
    vault,
};

/// Keys per user, expired ones included until the cleanup removes them.
pub const MAX_KEYS: i64 = 20;
/// The furthest out a new key may expire.
pub const MAX_DAYS: i64 = 366;
/// The longest history window short of "everything".
pub const MAX_HISTORY_DAYS: u32 = 3660;
/// Expired keys stay listed (as expired) this long, then the cleanup deletes them.
pub const EXPIRED_KEPT_SECS: i64 = 30 * 86_400;

/// A part of an entry a key can be denied. The overall mood is always visible:
/// without it there's nothing left to analyse.
///
/// Stored by name with each key, and a name this version doesn't know means no
/// access: a new variant would lock keys out of an older version after a
/// rollback. So events are covered by the fields that were there before them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Field {
    /// Happiness, stress, energy and anxiety.
    Scales,
    /// Sleep hours and sleep quality.
    Sleep,
    /// The day's and every event's, and feelings as a whole.
    Emotions,
    /// The day's and every event's.
    Activities,
    /// Events, how anything noted felt, and the old highlight.
    Highlight,
    Gratitude,
    /// The day's journal, journal notes, and what's written with a feeling.
    Journal,
}

impl Field {
    pub const ALL: [Field; 7] = [
        Field::Scales,
        Field::Sleep,
        Field::Emotions,
        Field::Activities,
        Field::Highlight,
        Field::Gratitude,
        Field::Journal,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Field::Scales => "scales",
            Field::Sleep => "sleep",
            Field::Emotions => "emotions",
            Field::Activities => "activities",
            Field::Highlight => "highlight",
            Field::Gratitude => "gratitude",
            Field::Journal => "journal",
        }
    }

    /// What it covers, for messages.
    pub fn describe(self) -> &'static str {
        match self {
            Field::Highlight => "events",
            f => f.as_str(),
        }
    }

    /// The field that decides whether a kind of event can be seen at all.
    fn of_kind(kind: Kind) -> Field {
        match kind {
            Kind::Event => Field::Highlight,
            Kind::Journal => Field::Journal,
            Kind::Feeling => Field::Emotions,
        }
    }

    /// Whether `ev` has anything in this field.
    pub fn in_event(self, ev: &Event) -> bool {
        self == Field::of_kind(ev.kind)
            || match self {
                Field::Emotions => !ev.emotions.is_empty(),
                Field::Activities => !ev.activities.is_empty(),
                Field::Highlight => ev.sentiment.is_some(),
                Field::Journal => ev.kind == Kind::Feeling && ev.text.is_some(),
                Field::Scales | Field::Sleep | Field::Gratitude => false,
            }
    }

    /// Remove this field from `events`.
    fn clear_events(self, events: &mut Vec<Event>) {
        events.retain(|e| Field::of_kind(e.kind) != self);
        for e in events {
            match self {
                Field::Emotions => e.emotions.clear(),
                Field::Activities => e.activities.clear(),
                Field::Highlight => e.sentiment = None,
                Field::Journal if e.kind == Kind::Feeling => e.text = None,
                Field::Journal | Field::Scales | Field::Sleep | Field::Gratitude => {}
            }
        }
    }

    /// The entry properties (as in [`EntryData`]'s JSON) this field covers.
    pub fn properties(self) -> &'static [&'static str] {
        match self {
            Field::Scales => &["happiness", "stress", "energy", "anxiety"],
            Field::Sleep => &["sleep_hours", "sleep_quality"],
            Field::Emotions => &["emotions"],
            Field::Activities => &["activities"],
            Field::Highlight => &["highlight", "highlight_sentiment"],
            Field::Gratitude => &["gratitude"],
            Field::Journal => &["journal"],
        }
    }

    /// Whether `data` has anything in this field, events aside.
    pub fn is_set(self, d: &EntryData) -> bool {
        match self {
            Field::Scales => {
                d.happiness.is_some()
                    || d.stress.is_some()
                    || d.energy.is_some()
                    || d.anxiety.is_some()
            }
            Field::Sleep => d.sleep_hours.is_some() || d.sleep_quality.is_some(),
            Field::Emotions => !d.emotions.is_empty(),
            Field::Activities => !d.activities.is_empty(),
            Field::Highlight => d.highlight.is_some() || d.highlight_sentiment.is_some(),
            Field::Gratitude => d.gratitude.is_some(),
            Field::Journal => d.journal.is_some(),
        }
    }

    /// Copy this field from `from` into `to`, events aside.
    pub fn copy_day(self, from: &EntryData, to: &mut EntryData) {
        match self {
            Field::Scales => {
                to.happiness = from.happiness;
                to.stress = from.stress;
                to.energy = from.energy;
                to.anxiety = from.anxiety;
            }
            Field::Sleep => {
                to.sleep_hours = from.sleep_hours;
                to.sleep_quality = from.sleep_quality;
            }
            Field::Emotions => to.emotions = from.emotions.clone(),
            Field::Activities => to.activities = from.activities.clone(),
            Field::Highlight => {
                to.highlight = from.highlight.clone();
                to.highlight_sentiment = from.highlight_sentiment.clone();
            }
            Field::Gratitude => to.gratitude = from.gratitude.clone(),
            Field::Journal => to.journal = from.journal.clone(),
        }
    }

    /// Clear this field in `d`, events included.
    pub fn clear(self, d: &mut EntryData) {
        self.copy_day(&EntryData::default(), d);
        self.clear_events(&mut d.events);
    }
}

/// What one key may do. Stored as JSON in `api_keys.permissions`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permissions {
    /// Log, change and delete entries.
    #[serde(default)]
    pub write: bool,
    /// Fields it may neither see nor change.
    #[serde(default)]
    pub hidden: Vec<Field>,
    /// How many days back it may see, today included; `None` for all of them.
    #[serde(default)]
    pub history_days: Option<u32>,
}

impl Permissions {
    /// Everything: what a browser session gets.
    pub fn full() -> Self {
        Self {
            write: true,
            hidden: Vec::new(),
            history_days: None,
        }
    }

    /// What a stored key may do. Unreadable means nothing, never everything.
    pub fn parse(stored: &str) -> Self {
        serde_json::from_str(stored).unwrap_or_else(|_| Self::none())
    }

    fn none() -> Self {
        Self {
            write: false,
            hidden: Field::ALL.to_vec(),
            history_days: Some(0),
        }
    }

    pub fn hides(&self, f: Field) -> bool {
        self.hidden.contains(&f)
    }

    /// Whether it can't see events of this kind at all.
    pub fn hides_kind(&self, kind: Kind) -> bool {
        self.hides(Field::of_kind(kind))
    }

    /// The earliest day it may see, if limited. A window of 0 days starts
    /// tomorrow, so it sees nothing.
    pub fn since(&self, today: Day) -> Option<Day> {
        self.history_days
            .map(|n| today.minus_days(i64::from(n)).plus_days(1))
    }

    /// Whether this key may see `day` at all.
    pub fn sees_day(&self, day: Day, today: Day) -> bool {
        self.since(today).is_none_or(|s| day >= s)
    }

    /// `data` with everything this key may not see removed.
    pub fn redact(&self, mut data: EntryData) -> EntryData {
        for f in &self.hidden {
            f.clear(&mut data);
        }
        data
    }

    /// Whether these permissions allow nothing that `other` doesn't.
    pub fn within(&self, other: &Permissions) -> bool {
        (!self.write || other.write)
            && other.hidden.iter().all(|f| self.hidden.contains(f))
            && match (self.history_days, other.history_days) {
                (_, None) => true,
                (None, Some(_)) => false,
                (Some(a), Some(b)) => a <= b,
            }
    }

    /// Checked and normalised.
    fn validate(mut self) -> AppResult<Self> {
        self.hidden.sort_unstable();
        self.hidden.dedup();
        if let Some(n) = self.history_days
            && !(1..=MAX_HISTORY_DAYS).contains(&n)
        {
            return Err(AppError::BadRequest(format!(
                "history_days must be between 1 and {MAX_HISTORY_DAYS}, or null for all of them."
            )));
        }
        Ok(self)
    }

    /// A sentence for the agent about what it can't do, if anything.
    pub fn describe_limits(&self) -> Option<String> {
        let mut parts = Vec::new();
        if !self.write {
            parts.push("it is read-only".to_string());
        }
        if let Some(n) = self.history_days {
            parts.push(format!(
                "it only sees the last {n} day{} (older days look empty)",
                if n == 1 { "" } else { "s" }
            ));
        }
        if !self.hidden.is_empty() {
            let names: Vec<&str> = self.hidden.iter().map(|f| f.describe()).collect();
            parts.push(format!(
                "it can't see or change these fields, which always look empty: {}",
                names.join(", ")
            ));
        }
        (!parts.is_empty()).then(|| format!("This key is limited: {}.", parts.join("; ")))
    }
}

/// A key as the web UI sees it.
#[derive(Serialize)]
pub struct KeyInfo {
    id: String,
    name: String,
    /// The key's first characters, to tell keys apart.
    prefix: String,
    permissions: Permissions,
    created_at: i64,
    /// `None` only for keys made before keys had to expire.
    expires_at: Option<i64>,
    last_used_at: Option<i64>,
    expired: bool,
    /// Calls made with it in the last 7 days (`activity.rs`).
    calls_7d: i64,
}

impl From<ApiKeyRow> for KeyInfo {
    fn from(k: ApiKeyRow) -> Self {
        Self {
            permissions: Permissions::parse(&k.permissions),
            expired: k.expires_at.is_some_and(|t| t <= db::now()),
            id: k.id,
            name: k.name,
            prefix: k.prefix,
            created_at: k.created_at,
            expires_at: k.expires_at,
            last_used_at: k.last_used_at,
            calls_7d: 0,
        }
    }
}

/// `GET /api/keys`. Works while locked, so keys can always be seen and revoked.
pub async fn list(State(state): State<AppState>, auth: AuthUser) -> AppResult<Json<Vec<KeyInfo>>> {
    auth.require_session()?;
    let counts = state
        .db
        .activity_counts(&auth.user_id, db::now() - 7 * 86_400)
        .await?;
    Ok(Json(
        state
            .db
            .list_api_keys(&auth.user_id)
            .await?
            .into_iter()
            .map(|k| {
                let calls_7d = counts.get(&k.id).copied().unwrap_or(0);
                KeyInfo {
                    calls_7d,
                    ..KeyInfo::from(k)
                }
            })
            .collect(),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateBody {
    name: String,
    /// Unix seconds, between an hour and [`MAX_DAYS`] from now.
    expires_at: i64,
    permissions: Permissions,
}

/// The legacy `scope` column, kept filled so an older build still reads keys right.
fn scope(p: &Permissions) -> &'static str {
    if p.write { "readwrite" } else { "read" }
}

fn to_json(p: &Permissions) -> AppResult<String> {
    serde_json::to_string(p).map_err(|e| AppError::Internal(e.into()))
}

/// `POST /api/keys`: make a key. The reply carries `key`, once. Needs the
/// diary unlocked, so a stolen session alone can't mint a key that would read
/// the diary after its owner's next unlock.
pub async fn create(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<CreateBody>,
) -> AppResult<Json<Value>> {
    auth.require_session()?;
    vault::key_for(&state, &auth.user_id).await?;
    let name = clean_name(&body.name, 64)?;
    let now = db::now();
    if body.expires_at < now + 3600 || body.expires_at > now + MAX_DAYS * 86_400 {
        return Err(AppError::BadRequest(format!(
            "A key must expire between an hour and {MAX_DAYS} days from now."
        )));
    }
    let perms = body.permissions.validate()?;
    if state.db.count_api_keys(&auth.user_id).await? >= MAX_KEYS {
        return Err(AppError::Conflict(format!(
            "You have {MAX_KEYS} keys already. Revoke one first."
        )));
    }

    let secret = format!("{API_KEY_PREFIX}{}", crypto::random_token(32));
    let id = Uuid::new_v4().to_string();
    let prefix: String = secret.chars().take(API_KEY_PREFIX.len() + 6).collect();
    state
        .db
        .insert_api_key(&db::NewApiKey {
            id: &id,
            user_id: &auth.user_id,
            name: &name,
            prefix: &prefix,
            key_hash: &sha256_hex(&secret),
            scope: scope(&perms),
            permissions: &to_json(&perms)?,
            expires_at: body.expires_at,
        })
        .await?;
    tracing::info!(user_id = %auth.user_id, key_id = %id, "created an API key");
    let key = state
        .db
        .list_api_keys(&auth.user_id)
        .await?
        .into_iter()
        .find(|k| k.id == id)
        .map(KeyInfo::from)
        .ok_or(AppError::NotFound)?;
    // The full key is returned exactly once, to the signed-in browser session.
    let mut out = serde_json::to_value(key).map_err(|e| AppError::Internal(e.into()))?;
    out["key"] = json!(secret);
    Ok(Json(out))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateBody {
    name: String,
    permissions: Permissions,
}

/// `PATCH /api/keys/{id}`: rename a key or change what it may do. Giving it
/// more than it had needs the diary unlocked, like making one. The expiry
/// can't be extended: make a new key instead.
pub async fn update(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    Json(body): Json<UpdateBody>,
) -> AppResult<Json<Value>> {
    auth.require_session()?;
    let name = clean_name(&body.name, 64)?;
    let perms = body.permissions.validate()?;
    let current = state
        .db
        .list_api_keys(&auth.user_id)
        .await?
        .into_iter()
        .find(|k| k.id == id)
        .ok_or(AppError::NotFound)?;
    if !perms.within(&Permissions::parse(&current.permissions)) {
        vault::key_for(&state, &auth.user_id).await?;
    }
    if !state
        .db
        .update_api_key(&auth.user_id, &id, &name, scope(&perms), &to_json(&perms)?)
        .await?
    {
        return Err(AppError::NotFound);
    }
    tracing::info!(user_id = %auth.user_id, key_id = %id, "changed an API key");
    Ok(Json(json!({ "ok": true })))
}

/// `DELETE /api/keys/{id}`: revoke a key at once.
pub async fn delete(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    auth.require_session()?;
    if !state.db.delete_api_key(&auth.user_id, &id).await? {
        return Err(AppError::NotFound);
    }
    tracing::info!(user_id = %auth.user_id, key_id = %id, "revoked an API key");
    Ok(Json(json!({ "ok": true })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn day(s: &str) -> Day {
        s.parse().unwrap()
    }

    #[test]
    fn unreadable_permissions_allow_nothing() {
        for stored in [
            "",
            "{",
            "{\"write\":true,\"admin\":true}",
            "{\"hidden\":[\"mood\"]}",
        ] {
            let p = Permissions::parse(stored);
            assert!(!p.write, "{stored}");
            assert_eq!(p.hidden, Field::ALL.to_vec());
            assert!(!p.sees_day(day("2026-12-05"), day("2026-12-05")));
        }
    }

    #[test]
    fn migrated_keys_keep_their_access() {
        assert_eq!(Permissions::parse(r#"{"write":true}"#), Permissions::full());
        let read = Permissions::parse(r#"{"write":false}"#);
        assert!(!read.write && read.hidden.is_empty() && read.history_days.is_none());
    }

    #[test]
    fn history_window_includes_today() {
        let today = day("2026-12-05");
        let p = Permissions {
            history_days: Some(7),
            ..Permissions::full()
        };
        assert_eq!(p.since(today), Some(day("2026-11-29")));
        assert!(p.sees_day(day("2026-11-29"), today));
        assert!(!p.sees_day(day("2026-11-28"), today));
        assert!(Permissions::full().sees_day(day("1990-01-01"), today));
    }

    #[test]
    fn within_compares_every_permission() {
        let narrow = Permissions {
            write: false,
            hidden: vec![Field::Journal, Field::Gratitude],
            history_days: Some(30),
        };
        assert!(narrow.within(&Permissions::full()));
        assert!(narrow.within(&narrow));
        assert!(!Permissions::full().within(&narrow));
        let more_days = Permissions {
            history_days: Some(31),
            ..narrow.clone()
        };
        assert!(!more_days.within(&narrow));
        let fewer_hidden = Permissions {
            hidden: vec![Field::Journal],
            ..narrow.clone()
        };
        assert!(!fewer_hidden.within(&narrow));
        let writes = Permissions {
            write: true,
            ..narrow.clone()
        };
        assert!(!writes.within(&narrow));
    }

    #[test]
    fn validate_normalises_and_bounds() {
        let p = Permissions {
            write: false,
            hidden: vec![Field::Journal, Field::Scales, Field::Journal],
            history_days: Some(30),
        }
        .validate()
        .unwrap();
        assert_eq!(p.hidden, [Field::Scales, Field::Journal]);
        for bad in [0, MAX_HISTORY_DAYS + 1] {
            assert!(
                Permissions {
                    history_days: Some(bad),
                    ..Permissions::full()
                }
                .validate()
                .is_err()
            );
        }
    }

    #[test]
    fn every_entry_property_but_mood_and_events_belongs_to_one_field() {
        let all = serde_json::to_value(EntryData::default()).unwrap();
        let mut props: Vec<&str> = Field::ALL
            .iter()
            .flat_map(|f| f.properties())
            .copied()
            .collect();
        // Events are covered part by part: `Field::clear_events`.
        props.extend(["mood", "events"]);
        props.sort_unstable();
        let mut keys: Vec<&str> = all
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(props, keys);
    }
}
