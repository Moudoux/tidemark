//! A minimal Model Context Protocol server (Streamable HTTP, stateless JSON
//! responses) so an LLM can read — and, with a read/write key, add to — the diary.
//!
//! Endpoint: `POST /mcp` with `Authorization: Bearer tdm_...`. What a key
//! may see and do is its own (`keys.rs`): the tool list, the `log_entry`
//! schema and the instructions follow it, and `entries.rs` enforces it.

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::{Map, Value, json};

use crate::{
    AppState, activity,
    auth::{AuthUser, Via, check_origin_headers},
    day::Day,
    entries::{self, Event, Kind},
    error::AppError,
    keys::{Field, Permissions},
};

const SUPPORTED_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

const INSTRUCTIONS: &str = "Tidemark is the user's private mood diary. A day holds any number of `events`, \
each with a `kind`: `event` (something that happened), `journal` (free writing about an ordinary day) or `feeling` \
(an emotion without an event). Each has text, and optionally a local time, emotions, activities and whether it was \
good, bad or mixed. A day may also have an overall mood (1 = rough … 5 = great), sleep hours, its own emotion and \
activity tags and something they were grateful for. Everything is optional: a missing mood or field means it wasn't \
recorded, not that it was bad or neutral. Older days may instead have 1–10 scales (happiness, stress, energy, \
anxiety, sleep quality), one 'highlight' and a `journal` text; the user no longer fills in the scales. Start with \
`get_context` to learn today's date and recent state. \
When analysing, be warm, encouraging and specific: point out patterns (e.g. which activities line up with \
better days), celebrate progress and streaks, and suggest small, kind, practical steps. You are not a \
therapist; if entries suggest the user may be in crisis or at risk of harm, gently encourage reaching out to \
someone they trust or a local crisis line.";

pub async fn handle(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth: AuthUser,
    Json(body): Json<Value>,
) -> Response {
    if !matches!(auth.via, Via::ApiKey { .. }) {
        // Browser sessions shouldn't drive MCP; this keeps the CSRF surface tiny.
        return AppError::Forbidden("Use an API key (Authorization: Bearer ...) for MCP.".into())
            .into_response();
    }
    // MCP's rule against DNS rebinding: a browser page elsewhere mustn't reach us.
    if let Err(e) = check_origin_headers(&headers, &state) {
        return e.into_response();
    }

    let responses: Vec<Value> = match body {
        Value::Array(batch) => {
            let mut out = Vec::new();
            for msg in batch {
                if let Some(r) = handle_message(&state, &auth, msg).await {
                    out.push(r);
                }
            }
            if out.is_empty() {
                return StatusCode::ACCEPTED.into_response();
            }
            return Json(Value::Array(out)).into_response();
        }
        msg => handle_message(&state, &auth, msg)
            .await
            .into_iter()
            .collect(),
    };
    match responses.into_iter().next() {
        Some(r) => Json(r).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

async fn handle_message(state: &AppState, auth: &AuthUser, msg: Value) -> Option<Value> {
    let id = msg.get("id").cloned();
    let method = msg
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let params = msg.get("params").cloned().unwrap_or(Value::Null);

    // Notifications and client responses get no reply.
    let id = id?;
    if method.is_empty() {
        return None;
    }

    let result = match method.as_str() {
        "initialize" => Ok(initialize(&params, &auth.permissions())),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tools(&auth.permissions()) })),
        "tools/call" => Ok(call_tool(state, auth, &params).await),
        "prompts/list" => Ok(json!({ "prompts": prompts() })),
        "prompts/get" => get_prompt(&params),
        "resources/list" => Ok(json!({ "resources": [] })),
        "resources/templates/list" => Ok(json!({ "resourceTemplates": [] })),
        _ => Err((-32601, format!("Method not found: {method}"))),
    };

    Some(match result {
        Ok(r) => json!({ "jsonrpc": "2.0", "id": id, "result": r }),
        Err((code, message)) => {
            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
        }
    })
}

fn initialize(params: &Value, perms: &Permissions) -> Value {
    let requested = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let version = if SUPPORTED_VERSIONS.contains(&requested) {
        requested
    } else {
        SUPPORTED_VERSIONS[0]
    };
    json!({
        "protocolVersion": version,
        "capabilities": { "tools": { "listChanged": false }, "prompts": { "listChanged": false } },
        "serverInfo": { "name": "tidemark", "title": "Tidemark mood diary", "version": env!("CARGO_PKG_VERSION") },
        "instructions": match perms.describe_limits() {
            Some(limits) => format!("{INSTRUCTIONS}\n\n{limits}"),
            None => INSTRUCTIONS.to_string(),
        },
    })
}

fn date_prop(desc: &str) -> Value {
    json!({ "type": "string", "format": "date", "description": desc })
}

fn tools(perms: &Permissions) -> Vec<Value> {
    let read_only = json!({ "readOnlyHint": true, "openWorldHint": false });
    let mut t = vec![
        json!({
            "name": "get_context",
            "title": "Today & recent days",
            "description": "Today's date, the user's name, the last 7 days with their events, and a 30-day summary. Call this first.",
            "inputSchema": { "type": "object", "properties": {} },
            "annotations": read_only,
        }),
        json!({
            "name": "list_entries",
            "title": "List diary entries",
            "description": "Every day with something recorded between two dates (inclusive), with its events and day fields. Defaults to the last 30 days.",
            "inputSchema": { "type": "object", "properties": {
                "from": date_prop("Start date YYYY-MM-DD"),
                "to": date_prop("End date YYYY-MM-DD (default today)"),
            }},
            "annotations": read_only,
        }),
        json!({
            "name": "get_entry",
            "title": "Get one day",
            "description": "Everything recorded on a single date, if anything: its events and day fields.",
            "inputSchema": { "type": "object", "properties": { "date": date_prop("YYYY-MM-DD") }, "required": ["date"] },
            "annotations": read_only,
        }),
        json!({
            "name": "mood_summary",
            "title": "Mood summary",
            "description": "Aggregated insights for a period: the 30 newest events, how many were good, mixed or bad, emotions and activities (counted once a day) with their effect on mood, mood average, trend and distribution, weekday pattern, streaks, old highlights and gratitude notes. Mood numbers only cover the `days_with_mood`. Use `period` or explicit dates.",
            "inputSchema": { "type": "object", "properties": {
                "period": { "type": "string", "enum": ["week", "month", "quarter", "year"], "description": "Rolling window ending today" },
                "from": date_prop("Start date YYYY-MM-DD"),
                "to": date_prop("End date YYYY-MM-DD"),
            }},
            "annotations": read_only,
        }),
    ];
    if !perms.write {
        return t;
    }
    let kinds: Vec<&str> = Kind::ALL
        .into_iter()
        .filter(|k| !perms.hides_kind(*k))
        .map(Kind::as_str)
        .collect();
    if !kinds.is_empty() {
        let mut props = json!({
            "kind": { "type": "string", "enum": kinds, "default": "event", "description": "event: something that happened; journal: free writing about the day; feeling: an emotion without an event" },
            "text": { "type": "string", "description": "What happened, in the user's words. Required, except for a feeling with emotions" },
            "date": date_prop("YYYY-MM-DD (default today)"),
            "time": { "type": "string", "pattern": "^([01][0-9]|2[0-3]):[0-5][0-9]$", "description": "Local time HH:MM. Left out, it's now for today and unknown for other days" },
        });
        for (f, name, schema) in [
            (
                Field::Highlight,
                "sentiment",
                json!({ "type": "string", "enum": ["good", "bad", "mixed"], "description": "Only if the user said or clearly implied it" }),
            ),
            (Field::Emotions, "emotions", tags_prop()),
            (Field::Activities, "activities", tags_prop()),
        ] {
            if !perms.hides(f) {
                props[name] = schema;
            }
        }
        t.push(json!({
            "name": "add_event",
            "title": "Add an event, note or feeling",
            "description": "Add one event, journal note or feeling to a day, keeping everything else. Only do this when the user explicitly asks you to record something. Call it once for each separate thing.",
            "inputSchema": { "type": "object", "properties": props },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false },
        }));
    }
    let mut props = json!({
        "date": date_prop("YYYY-MM-DD (default today)"),
        "mood": { "type": ["integer", "null"], "minimum": 1, "maximum": 5, "description": "The day overall: 1 rough, 2 low, 3 okay, 4 good, 5 great" },
        "sleep_hours": { "type": ["number", "null"], "minimum": 0, "maximum": 24 },
        "emotions": tags_prop(),
        "activities": tags_prop(),
        "gratitude": { "type": ["string", "null"] },
    });
    // A key can't set what it can't see.
    if let Some(o) = props.as_object_mut() {
        for p in perms.hidden.iter().flat_map(|f| f.properties()) {
            o.remove(*p);
        }
    }
    t.push(json!({
        "name": "log_entry",
        "title": "Set a day's mood or details",
        "description": "Set fields about a day as a whole, creating it if needed. Only do this when the user explicitly asks you to record something. Fields you omit stay as they are, null clears one, and lists are replaced. For something that happened, use `add_event`.",
        "inputSchema": { "type": "object", "properties": props },
        "annotations": { "readOnlyHint": false, "destructiveHint": true, "idempotentHint": true, "openWorldHint": false },
    }));
    if !perms.hides(Field::Journal) {
        t.push(json!({
            "name": "add_journal_note",
            "title": "Add a journal note",
            "description": "Add a journal note to a day, keeping everything else. Only do this when the user explicitly asks you to record something.",
            "inputSchema": { "type": "object", "required": ["text"], "properties": {
                "date": date_prop("YYYY-MM-DD (default today)"),
                "text": { "type": "string" },
            }},
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false },
        }));
    }
    t
}

fn tags_prop() -> Value {
    json!({ "type": "array", "items": { "type": "string" } })
}

fn ok(value: Value) -> Value {
    json!({ "content": [{ "type": "text", "text": serde_json::to_string_pretty(&value).unwrap_or_default() }], "isError": false })
}

fn tool_error(msg: impl Into<String>) -> Value {
    json!({ "content": [{ "type": "text", "text": msg.into() }], "isError": true })
}

fn str_arg<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

async fn call_tool(state: &AppState, auth: &AuthUser, params: &Value) -> Value {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let result = run_tool(state, auth, name, &args).await;
    // Who called what, never the arguments or results.
    tracing::info!(
        user_id = %auth.user_id,
        key_id = auth.key_id().unwrap_or_default(),
        tool = name,
        ok = result.is_ok(),
        "mcp tool call"
    );
    // The details go only into the key's activity log, sealed for its owner.
    activity::record(
        state,
        auth,
        name,
        result.is_ok(),
        call_detail(name, &args, &result),
    )
    .await;
    match result {
        Ok(v) => ok(v),
        Err(AppError::Internal(e)) => {
            tracing::error!("mcp tool {name} failed: {e:#}");
            tool_error("Internal error")
        }
        Err(e) => tool_error(e.to_string()),
    }
}

/// What the activity log keeps of a tool call: the dates, range or period
/// asked for, how many entries came back, for writes the date and the names
/// of the fields given, or the error. Never any entry's content.
fn call_detail(name: &str, args: &Value, result: &Result<Value, AppError>) -> Value {
    let mut d = Map::new();
    for k in ["date", "from", "to", "period"] {
        if let Some(v) = args.get(k).filter(|v| v.is_string()) {
            d.insert(k.into(), v.clone());
        }
    }
    let v = match result {
        Ok(v) => v,
        Err(e) => {
            d.insert("error".into(), json!(activity::error_text(e)));
            return Value::Object(d);
        }
    };
    let entries = match name {
        "get_context" => v["last_7_days"].as_array().map(Vec::len),
        "list_entries" => v["entries"].as_array().map(Vec::len),
        "get_entry" => Some(usize::from(!v.get("entry").is_some_and(Value::is_null))),
        "mood_summary" => v["entries_logged"]
            .as_u64()
            .and_then(|n| usize::try_from(n).ok()),
        _ => None,
    };
    if let Some(n) = entries {
        d.insert("entries".into(), json!(n));
    }
    // The range actually used, defaults applied.
    for k in ["from", "to"] {
        if let Some(s) = v.get(k).filter(|s| s.is_string()) {
            d.insert(k.into(), s.clone());
        }
    }
    match name {
        "log_entry" => {
            d.insert("date".into(), v["saved"]["date"].clone());
            d.insert("fields".into(), json!(activity::fields_given(args)));
        }
        "add_event" => {
            d.insert("date".into(), v["saved"]["date"].clone());
            d.insert("fields".into(), json!(activity::fields_given(args)));
        }
        "add_journal_note" => {
            d.insert("date".into(), v["saved"]["date"].clone());
            d.insert("fields".into(), json!(["journal"]));
        }
        _ => {}
    }
    Value::Object(d)
}

async fn run_tool(
    state: &AppState,
    auth: &AuthUser,
    name: &str,
    args: &Value,
) -> Result<Value, AppError> {
    let (today, time) = Day::now();
    let uid = &auth.user_id;
    let perms = auth.permissions();
    match name {
        "get_context" => {
            let user = state.db.get_user(uid).await?;
            let recent = entries::load_range(state, auth, today.minus_days(6), today).await?;
            let summary = entries::summarize(
                state,
                auth,
                perms
                    .since(today)
                    .map_or(today.minus_days(29), |s| s.max(today.minus_days(29))),
                today,
                today,
            )
            .await?;
            Ok(json!({
                "today": today.to_string(),
                "weekday": today.weekday_name(),
                "user_name": user.map(|u| u.display_name),
                "logged_today": recent.iter().any(|e| e.date == today.to_string()),
                "last_7_days": recent,
                "last_30_days_summary": summary,
                "mood_scale": { "1": "rough", "2": "low", "3": "okay", "4": "good", "5": "great" },
                "access": {
                    "can_write": perms.write,
                    "hidden_fields": perms.hidden,
                    "history_days": perms.history_days,
                    "note": perms.describe_limits(),
                },
            }))
        }
        "list_entries" => {
            let (from, to) =
                entries::resolve_range(str_arg(args, "from"), str_arg(args, "to"), today)?;
            Ok(
                json!({ "from": from.to_string(), "to": to.to_string(), "entries": entries::load_range(state, auth, from, to).await? }),
            )
        }
        "get_entry" => {
            let date = entries::parse_day(
                str_arg(args, "date")
                    .ok_or_else(|| AppError::BadRequest("date is required".into()))?,
            )?;
            Ok(match entries::load_one(state, auth, date).await? {
                Some(e) => json!(e),
                None => {
                    json!({ "date": date.to_string(), "entry": null, "note": "Nothing logged for this day." })
                }
            })
        }
        "mood_summary" => {
            let (from, to) = match str_arg(args, "period") {
                Some(p) => {
                    let days = match p {
                        "week" => 7,
                        "month" => 30,
                        "quarter" => 91,
                        "year" => 365,
                        other => {
                            return Err(AppError::BadRequest(format!("unknown period {other}")));
                        }
                    };
                    (today.minus_days(days - 1), today)
                }
                None => entries::resolve_range(str_arg(args, "from"), str_arg(args, "to"), today)?,
            };
            Ok(json!(
                entries::summarize(state, auth, from, to, today).await?
            ))
        }
        "add_event" => {
            auth.require_write()?;
            let date = date_or(args, today)?;
            let mut ev: Event = serde_json::from_value(without_date(args).into())
                .map_err(|e| AppError::BadRequest(format!("invalid event: {e}")))?;
            if ev.time.is_none() && date == today {
                ev.time = Some(time);
            }
            add_event(state, auth, date, ev).await
        }
        "log_entry" => {
            auth.require_write()?;
            let date = date_or(args, today)?;
            let saved = entries::update(state, auth, date, without_date(args)).await?;
            Ok(match saved {
                Some(e) => json!({ "saved": e }),
                None => {
                    json!({ "saved": { "date": date.to_string() }, "note": "Nothing is recorded for this day now." })
                }
            })
        }
        "add_journal_note" => {
            auth.require_write()?;
            let date = date_or(args, today)?;
            let ev = Event {
                kind: Kind::Journal,
                text: str_arg(args, "text").map(str::to_string),
                time: (date == today).then_some(time),
                ..Default::default()
            };
            add_event(state, auth, date, ev).await
        }
        other => Err(AppError::BadRequest(format!("Unknown tool: {other}"))),
    }
}

fn date_or(args: &Value, today: Day) -> Result<Day, AppError> {
    str_arg(args, "date").map_or(Ok(today), entries::parse_day)
}

fn without_date(args: &Value) -> Map<String, Value> {
    let mut o = args.as_object().cloned().unwrap_or_default();
    o.remove("date");
    o
}

async fn add_event(
    state: &AppState,
    auth: &AuthUser,
    date: Day,
    ev: Event,
) -> Result<Value, AppError> {
    let (entry, ev) = entries::add_event(state, auth, date, ev).await?;
    Ok(json!({ "saved": { "date": entry.date, "event": ev } }))
}

fn prompts() -> Value {
    json!([
        { "name": "weekly_reflection", "title": "Reflect on my week",
          "description": "A warm look back at the past 7 days with patterns and one small suggestion." },
        { "name": "monthly_review", "title": "Review my month",
          "description": "Trends, what helped, what drained, and wins to celebrate from the last 30 days." },
        { "name": "cheer_me_up", "title": "Cheer me up",
          "description": "Use my own good days and gratitude notes to lift my mood right now." },
    ])
}

fn get_prompt(params: &Value) -> Result<Value, (i64, String)> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let (description, text) = match name {
        "weekly_reflection" => (
            "Reflect on my week",
            "Please call `mood_summary` with period \"week\" and `list_entries` for the last 7 days. Then write me a \
             short, warm reflection: how my week went overall, what happened, any patterns you notice between my \
             activities, feelings, sleep and mood, one thing I should be proud of, and one small, concrete thing I could try next week. \
             Keep it kind and under 250 words.",
        ),
        "monthly_review" => (
            "Review my month",
            "Please call `mood_summary` with period \"month\". Give me a friendly monthly review: the overall trend, \
             which activities and emotions lined up with my better and harder days, my weekday pattern, streaks, \
             and a few good events, highlights or gratitude notes worth remembering. End with encouragement and two gentle \
             suggestions.",
        ),
        "cheer_me_up" => (
            "Cheer me up",
            "I'm having a tough moment. Please call `get_context`, then look back through my recent entries and \
             summaries for good events and days, things I was grateful for, and activities that tend to lift me. Remind me of \
             them warmly and specifically, and suggest one easy thing I could do right now that has helped me before.",
        ),
        _ => return Err((-32602, format!("Unknown prompt: {name}"))),
    };
    Ok(json!({
        "description": description,
        "messages": [{ "role": "user", "content": { "type": "text", "text": text } }],
    }))
}
