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
use chrono::{Duration, Local};
use serde_json::{Map, Value, json};

use crate::{
    AppState, activity,
    auth::{AuthUser, Via, check_origin_headers},
    entries::{self, EntryData, Sentiment},
    error::AppError,
    keys::{Field, Permissions},
};

const SUPPORTED_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

const INSTRUCTIONS: &str = "Tidemark is the user's private mood diary. Each day may have an entry with an \
overall mood (1 = rough … 5 = great), optional 1–10 scales for happiness, stress, energy, anxiety and sleep \
quality, sleep hours, emotion and activity tags, a notable event ('highlight'), something they were grateful \
for, and free-form journal text. Start with `get_context` to learn today's date and recent state. \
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

fn scale(desc: &str) -> Value {
    json!({ "type": "integer", "minimum": 1, "maximum": 10, "description": desc })
}

fn tools(perms: &Permissions) -> Vec<Value> {
    let read_only = json!({ "readOnlyHint": true, "openWorldHint": false });
    let mut t = vec![
        json!({
            "name": "get_context",
            "title": "Today & recent days",
            "description": "Today's date, the user's name, the last 7 days of entries and a 30-day summary. Call this first.",
            "inputSchema": { "type": "object", "properties": {} },
            "annotations": read_only,
        }),
        json!({
            "name": "list_entries",
            "title": "List diary entries",
            "description": "All entries between two dates (inclusive). Defaults to the last 30 days.",
            "inputSchema": { "type": "object", "properties": {
                "from": date_prop("Start date YYYY-MM-DD"),
                "to": date_prop("End date YYYY-MM-DD (default today)"),
            }},
            "annotations": read_only,
        }),
        json!({
            "name": "get_entry",
            "title": "Get one day",
            "description": "The entry for a single date, if any.",
            "inputSchema": { "type": "object", "properties": { "date": date_prop("YYYY-MM-DD") }, "required": ["date"] },
            "annotations": read_only,
        }),
        json!({
            "name": "mood_summary",
            "title": "Mood summary",
            "description": "Aggregated insights for a period: averages, trend, mood distribution, emotions and activities with their effect on mood, weekday pattern, streaks, highlights and gratitude notes. Use `period` or explicit dates.",
            "inputSchema": { "type": "object", "properties": {
                "period": { "type": "string", "enum": ["week", "month", "quarter", "year"], "description": "Rolling window ending today" },
                "from": date_prop("Start date YYYY-MM-DD"),
                "to": date_prop("End date YYYY-MM-DD"),
            }},
            "annotations": read_only,
        }),
    ];
    if perms.write {
        let mut props = json!({
            "date": date_prop("YYYY-MM-DD (default today)"),
            "mood": { "type": "integer", "minimum": 1, "maximum": 5, "description": "1 rough, 2 low, 3 okay, 4 good, 5 great" },
            "happiness": scale("1–10"), "stress": scale("1–10"), "energy": scale("1–10"),
            "anxiety": scale("1–10"), "sleep_quality": scale("1–10"),
            "sleep_hours": { "type": "number", "minimum": 0, "maximum": 24 },
            "emotions": { "type": "array", "items": { "type": "string" } },
            "activities": { "type": "array", "items": { "type": "string" } },
            "highlight": { "type": "string", "description": "Something particular that happened" },
            "highlight_sentiment": { "type": "string", "enum": ["positive", "neutral", "negative"] },
            "gratitude": { "type": "string" },
            "journal": { "type": "string" },
        });
        // A key can't set what it can't see.
        if let Some(o) = props.as_object_mut() {
            for f in &perms.hidden {
                for p in f.properties() {
                    o.remove(*p);
                }
            }
        }
        let hidden_note = if perms.hidden.is_empty() {
            ""
        } else {
            " Fields this key can't see are kept as they are."
        };
        t.push(json!({
            "name": "log_entry",
            "title": "Log or update a day",
            "description": format!("Create or replace the entry for a date. Only do this when the user explicitly asks you to record something. Fields you omit are cleared, so fetch the existing entry first and merge if updating.{hidden_note}"),
            "inputSchema": { "type": "object", "required": ["mood"], "properties": props },
            "annotations": { "readOnlyHint": false, "destructiveHint": true, "idempotentHint": true, "openWorldHint": false },
        }));
    }
    if perms.write && !perms.hides(Field::Journal) {
        t.push(json!({
            "name": "add_journal_note",
            "title": "Add a journal note",
            "description": "Append a note to a day's journal (keeps everything else). The day must already have an entry unless `mood` is given.",
            "inputSchema": { "type": "object", "required": ["text"], "properties": {
                "date": date_prop("YYYY-MM-DD (default today)"),
                "text": { "type": "string" },
                "mood": { "type": "integer", "minimum": 1, "maximum": 5, "description": "Required only if the day has no entry yet" },
            }},
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false },
        }));
    }
    t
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
    let today = Local::now().date_naive();
    let uid = &auth.user_id;
    let perms = auth.permissions();
    match name {
        "get_context" => {
            let user = state.db.get_user(uid).await?;
            let recent = entries::load_range(state, auth, today - Duration::days(6), today).await?;
            let summary = entries::summarize(
                state,
                auth,
                perms.since(today).map_or(today - Duration::days(29), |s| {
                    s.max(today - Duration::days(29))
                }),
                today,
                today,
            )
            .await?;
            Ok(json!({
                "today": today.to_string(),
                "weekday": today.format("%A").to_string(),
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
                    (today - Duration::days(days - 1), today)
                }
                None => entries::resolve_range(str_arg(args, "from"), str_arg(args, "to"), today)?,
            };
            Ok(json!(
                entries::summarize(state, auth, from, to, today).await?
            ))
        }
        "log_entry" => {
            auth.require_write()?;
            let date = match str_arg(args, "date") {
                Some(d) => entries::parse_day(d)?,
                None => today,
            };
            let mut obj = args.clone();
            if let Some(o) = obj.as_object_mut() {
                o.remove("date");
            }
            let data: EntryData = serde_json::from_value(obj)
                .map_err(|e| AppError::BadRequest(format!("invalid entry: {e}")))?;
            let saved = entries::save(state, auth, date, data).await?;
            Ok(json!({ "saved": saved }))
        }
        "add_journal_note" => {
            auth.require_write()?;
            if perms.hides(Field::Journal) {
                return Err(AppError::Forbidden(
                    "This API key may not change the journal.".into(),
                ));
            }
            let date = match str_arg(args, "date") {
                Some(d) => entries::parse_day(d)?,
                None => today,
            };
            let text = str_arg(args, "text")
                .ok_or_else(|| AppError::BadRequest("text is required".into()))?;
            let mut data = match entries::load_one(state, auth, date).await? {
                Some(e) => e.data,
                None => {
                    let mood = args.get("mood").and_then(Value::as_u64).ok_or_else(|| {
                        AppError::BadRequest(
                            "No entry for that day yet — include `mood` (1–5) to create one."
                                .into(),
                        )
                    })?;
                    EntryData {
                        mood: mood as u8,
                        highlight_sentiment: None::<Sentiment>,
                        ..Default::default()
                    }
                }
            };
            data.journal = Some(match data.journal.take() {
                Some(existing) => format!("{existing}\n\n{text}"),
                None => text.to_string(),
            });
            let saved = entries::save(state, auth, date, data).await?;
            Ok(json!({ "saved": saved }))
        }
        other => Err(AppError::BadRequest(format!("Unknown tool: {other}"))),
    }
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
             short, warm reflection: how my week went overall, any patterns you notice between my activities, sleep, \
             stress and mood, one thing I should be proud of, and one small, concrete thing I could try next week. \
             Keep it kind and under 250 words.",
        ),
        "monthly_review" => (
            "Review my month",
            "Please call `mood_summary` with period \"month\". Give me a friendly monthly review: the overall trend, \
             which activities and emotions lined up with my better and harder days, my weekday pattern, streaks, \
             and a few highlights or gratitude notes worth remembering. End with encouragement and two gentle \
             suggestions.",
        ),
        "cheer_me_up" => (
            "Cheer me up",
            "I'm having a tough moment. Please call `get_context`, then look back through my recent entries and \
             summaries for good days, things I was grateful for, and activities that tend to lift me. Remind me of \
             them warmly and specifically, and suggest one easy thing I could do right now that has helped me before.",
        ),
        _ => return Err((-32602, format!("Unknown prompt: {name}"))),
    };
    Ok(json!({
        "description": description,
        "messages": [{ "role": "user", "content": { "type": "text", "text": text } }],
    }))
}
