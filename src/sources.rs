//! Fail-closed transcript tailers for Claude Code, Codex, and Goose seats.
//! Unrecognized records are skipped rather than guessed at.

use crate::dash::{self, Pending, Tokens, TurnFacts};
use crate::frame::{tool_update, Envelope};
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// Maximum tool-call IDs tracked simultaneously inside one turn.
const MAX_TURN_TOOL_NAMES: usize = 512;

/// One parsed envelope with the cursor source/position that produced it.
#[derive(Debug, Clone)]
pub struct Item {
    pub seat: String,
    pub source: String,
    pub pos: u64,
    pub env: Envelope,
}

/// Conversation routing for a harness session.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Route {
    pub seat: String,
    pub channel: Option<String>,
    pub thread_root: Option<String>,
}

fn is_uuid(s: &str) -> bool {
    s.len() == 36 && s.bytes().filter(|b| *b == b'-').count() == 4
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Parses `"channel"` or `"channel/threadRootHex64"` into `(channel, thread_root)`.
pub fn split_conversation(conv: &str) -> (Option<String>, Option<String>) {
    let mut parts = conv.splitn(2, '/');
    let ch = parts.next().filter(|c| is_uuid(c)).map(str::to_string);
    let root = parts.next().filter(|r| is_hex64(r)).map(str::to_string);
    (ch, root)
}

pub fn envelope(
    kind: &str,
    ts: &str,
    route: &Route,
    session: &str,
    turn: &str,
    payload: Value,
) -> Envelope {
    let mut payload = payload;
    if let (Some(root), Value::Object(map)) = (&route.thread_root, &mut payload) {
        map.entry("threadRootEventId")
            .or_insert_with(|| Value::String(root.clone()));
    }
    Envelope {
        seq: 0,
        timestamp: ts.to_string(),
        kind: kind.to_string(),
        agent_index: None,
        channel_id: route.channel.clone(),
        session_id: Some(session.to_string()),
        turn_id: Some(turn.to_string()),
        started_at: None,
        payload,
        summarize: None,
    }
}

fn ms(ts: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(ts)
        .ok()
        .map(|t| t.timestamp_millis())
}

#[allow(clippy::too_many_arguments)]
fn end(
    kind: &str,
    ts: &str,
    route: &Route,
    session: &str,
    turn: &str,
    mut payload: Value,
    st: &mut TurnState,
    error: Option<&str>,
) -> Envelope {
    let facts = std::mem::take(&mut st.facts);
    st.names.clear();
    st.prompt_open = false;
    payload["dash"] = dash::dash(&facts, ms(ts).unwrap_or(0), error, "");
    let mut e = envelope(kind, ts, route, session, turn, payload);
    e.summarize = dash::summary_input(&facts).map(|input| Pending {
        input,
        error: error.map(str::to_string),
    });
    e
}

fn begin(st: &mut TurnState, turn: &str, ts: &str) {
    st.turn = Some(turn.to_string());
    st.names.clear();
    st.facts = TurnFacts {
        started_ms: ms(ts),
        ..TurnFacts::default()
    };
}

fn record_tool_name(st: &mut TurnState, id: &str, name: &str) {
    if !id.is_empty() && st.names.len() < MAX_TURN_TOOL_NAMES {
        st.names.insert(id.to_string(), name.to_string());
    }
}

fn unix_rfc3339(secs: i64) -> String {
    chrono::DateTime::from_timestamp(secs, 0)
        .unwrap_or_default()
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

// ---------------------------------------------------------------------------
// Routing tables read from Buzz Desktop's non-secret agents/state store.

/// Claude Code session routes (`sessionId -> Route`), supporting both:
/// - stock `buzz.claude-code.sessions.v1:<seat_pubkey>`
/// - `kvncrw.buzz-claude-subscription/session/v1/[seat, relay, conversation]`
pub fn claude_routes(state_dir: &Path) -> HashMap<String, Route> {
    let mut out = HashMap::new();
    let Ok(dir) = std::fs::read_dir(state_dir) else {
        return out;
    };
    for entry in dir.flatten() {
        let raw_name = entry.file_name().to_string_lossy().to_string();
        let decoded_name = percent_decode(&raw_name);
        let is_stock = decoded_name.starts_with("buzz.claude-code.sessions.v1");
        let is_sub =
            raw_name.starts_with("kvncrw.buzz-claude-subscription") || raw_name.starts_with('~');
        if !is_stock && !is_sub {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(entry.path()) else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        let (key, value) = match v.get("key").and_then(Value::as_str) {
            Some(k) => (
                k.to_string(),
                v.get("value")
                    .and_then(Value::as_str)
                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
                    .or_else(|| v.get("value").cloned()),
            ),
            None => (decoded_name, Some(v)),
        };

        // 1. Stock Buzz Claude Code: `buzz.claude-code.sessions.v1:<agent>`
        if let Some(rest) = key.strip_prefix("buzz.claude-code.sessions.v1:") {
            let Some(seat) = rest.rsplit(':').next().filter(|s| is_hex64(s)) else {
                continue;
            };
            let Some(map) = value.as_ref().and_then(Value::as_object) else {
                continue;
            };
            for (conv, rec) in map {
                let Some(id) = rec.get("id").and_then(Value::as_str) else {
                    continue;
                };
                let (channel, thread_root) = split_conversation(conv);
                out.insert(
                    id.to_string(),
                    Route {
                        seat: seat.to_string(),
                        channel,
                        thread_root,
                    },
                );
            }
            continue;
        }

        // 2. Claude subscription plugin: `kvncrw.buzz-claude-subscription/session/v1/[seat, relay, conv]`
        if let Some(arr) = key.strip_prefix("kvncrw.buzz-claude-subscription/session/v1/") {
            let Ok(arr) = serde_json::from_str::<Vec<String>>(arr) else {
                continue;
            };
            let (Some(seat), Some(conv)) = (arr.first().filter(|s| is_hex64(s)), arr.get(2)) else {
                continue;
            };
            let Some(id) = value
                .as_ref()
                .and_then(|v| v.get("id"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            let (channel, thread_root) = split_conversation(conv);
            out.insert(
                id.to_string(),
                Route {
                    seat: seat.clone(),
                    channel,
                    thread_root,
                },
            );
        }
    }
    out
}

/// Codex sessions (`threadId -> Route`) from `buzz.codex.sessions.v20:<relay>:<owner>:<seat>`.
pub fn codex_routes(state_dir: &Path) -> HashMap<String, Route> {
    let mut out = HashMap::new();
    let Ok(dir) = std::fs::read_dir(state_dir) else {
        return out;
    };
    for entry in dir.flatten() {
        let name = percent_decode(&entry.file_name().to_string_lossy());
        let Some(rest) = name.strip_prefix("buzz.codex.sessions.v20:") else {
            continue;
        };
        let Some(seat) = rest.rsplit(':').next().filter(|s| is_hex64(s)) else {
            continue;
        };
        let Ok(text) = std::fs::read_to_string(entry.path()) else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        let v = match v.get("value") {
            Some(Value::String(s)) => serde_json::from_str::<Value>(s).unwrap_or(Value::Null),
            Some(other) => other.clone(),
            None => v,
        };
        let Some(map) = v.as_object() else { continue };
        for (conv, rec) in map {
            let Some(thread) = rec.get("threadId").and_then(Value::as_str) else {
                continue;
            };
            let parts: Vec<String> = serde_json::from_str(conv).unwrap_or_default();
            let channel = parts.first().filter(|c| is_uuid(c)).cloned();
            let thread_root = parts.get(1).filter(|r| is_hex64(r)).cloned();
            out.insert(
                thread.to_string(),
                Route {
                    seat: seat.to_string(),
                    channel,
                    thread_root,
                },
            );
        }
    }
    out
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(x) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(x);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------------------------------------------------------------------------
// JSONL tailing shared by Claude and Codex.

/// Reads complete newline-terminated lines from `pos`; leaves partial trailing
/// lines for the next pass. Restarts at 0 if the file was truncated/replaced.
pub fn read_lines(path: &Path, pos: u64) -> Result<Vec<(String, u64)>> {
    let mut f = std::fs::File::open(path).with_context(|| path.display().to_string())?;
    let len = f.metadata()?.len();
    let start = if len < pos { 0 } else { pos };
    f.seek(SeekFrom::Start(start))?;
    let mut r = BufReader::new(f);
    let mut out = Vec::new();
    let mut off = start;
    loop {
        let mut line = String::new();
        let n = r.read_line(&mut line)?;
        if n == 0 || !line.ends_with('\n') {
            break;
        }
        off += n as u64;
        out.push((line, off));
    }
    Ok(out)
}

#[derive(Default, Debug, Clone)]
pub struct TurnState {
    pub turn: Option<String>,
    pub names: HashMap<String, String>,
    pub facts: TurnFacts,
    pub prompt_open: bool,
    pub codex_total: Option<u64>,
    pub agy_text: String,
}

fn text_of(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Array(a) => Some(
            a.iter()
                .filter_map(|x| x.get("text").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        _ => None,
    }
}

/// Parses one Claude Code JSONL record into observer envelopes.
pub fn parse_claude(
    rec: &Value,
    session: &str,
    route: &Route,
    st: &mut TurnState,
) -> Vec<Envelope> {
    let mut out = Vec::new();
    if rec.get("isSidechain").and_then(Value::as_bool) == Some(true) {
        return out;
    }
    let ts = rec
        .get("timestamp")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if ts.is_empty() {
        return out;
    }
    let ty = rec.get("type").and_then(Value::as_str).unwrap_or_default();
    let msg = rec.get("message").cloned().unwrap_or(Value::Null);
    let content = msg.get("content").cloned().unwrap_or(Value::Null);
    match ty {
        "user" => {
            let blocks = content.as_array().cloned().unwrap_or_default();
            let results: Vec<&Value> = blocks
                .iter()
                .filter(|b| b["type"] == "tool_result")
                .collect();
            if results.is_empty() {
                let turn = rec
                    .get("promptId")
                    .or_else(|| rec.get("uuid"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                if turn.is_empty() {
                    return out;
                }
                if st.turn.as_deref() != Some(turn.as_str()) {
                    begin(st, &turn, ts);
                    let mut e = envelope("turn_started", ts, route, session, &turn, json!({}));
                    e.started_at = Some(ts.to_string());
                    out.push(e);
                }
                if let Some(t) = text_of(&content) {
                    st.facts.see_prompt(&t);
                }
            } else {
                if st.turn.is_none() {
                    let Some(p) = rec.get("promptId").and_then(Value::as_str) else {
                        return out;
                    };
                    begin(st, p, ts);
                    out.push(envelope(
                        "turn_started",
                        ts,
                        route,
                        session,
                        p,
                        json!({"adopted": true}),
                    ));
                }
                let turn = st.turn.clone().expect("turn");
                for b in results {
                    let id = b["tool_use_id"].as_str().unwrap_or_default();
                    let status = if b["is_error"].as_bool() == Some(true) {
                        st.facts.last_tool_failed = true;
                        "failed"
                    } else {
                        "completed"
                    };
                    let output = text_of(&b["content"]).map(Value::String);
                    let name = st.names.remove(id);
                    out.push(envelope(
                        "acp_read",
                        ts,
                        route,
                        session,
                        &turn,
                        tool_update(session, id, name.as_deref(), status, None, output.as_ref()),
                    ));
                }
            }
        }
        "assistant" => {
            let Some(turn) = st.turn.clone() else {
                return out;
            };
            if rec.get("isApiErrorMessage").and_then(Value::as_bool) == Some(true) {
                let text = text_of(&content).unwrap_or_default();
                out.push(end(
                    "turn_error",
                    ts,
                    route,
                    session,
                    &turn,
                    json!({"error": crate::frame::scrub(&text)}),
                    st,
                    Some(&text),
                ));
                st.turn = None;
                return out;
            }
            if let Some(m) = msg.get("model").and_then(Value::as_str) {
                st.facts.see_model(m);
            }
            if let Some(u) = msg.get("usage").filter(|u| u.is_object()) {
                let id = msg.get("id").and_then(Value::as_str).unwrap_or_default();
                if id.is_empty() || st.facts.usage_ids.insert(id.to_string()) {
                    let n = |k: &str| u.get(k).and_then(Value::as_u64).unwrap_or(0);
                    let (cr, cw) = (
                        n("cache_read_input_tokens"),
                        n("cache_creation_input_tokens"),
                    );
                    st.facts.see_usage(Tokens {
                        input: n("input_tokens") + cr + cw,
                        output: n("output_tokens"),
                        cache_read: cr,
                        cache_write: cw,
                    });
                }
            }
            for b in content.as_array().cloned().unwrap_or_default() {
                if b["type"] == "text" {
                    if let Some(t) = b["text"].as_str() {
                        st.facts.see_text(t);
                    }
                }
                if b["type"] == "tool_use" {
                    let id = b["id"].as_str().unwrap_or_default();
                    let name = b["name"].as_str().unwrap_or("tool");
                    st.facts.see_tool(name);
                    record_tool_name(st, id, name);
                    out.push(envelope(
                        "acp_read",
                        ts,
                        route,
                        session,
                        &turn,
                        tool_update(session, id, Some(name), "pending", Some(&b["input"]), None),
                    ));
                }
            }
            if msg.get("stop_reason").and_then(Value::as_str) == Some("end_turn") {
                out.push(end(
                    "turn_completed",
                    ts,
                    route,
                    session,
                    &turn,
                    json!({"outcome": "completed"}),
                    st,
                    None,
                ));
                st.turn = None;
            }
        }
        "system"
            if rec.get("subtype").and_then(Value::as_str) == Some("api_error")
                && st.turn.is_some()
                && rec.get("retryAttempt").is_some() =>
        {
            let error = rec.get("error").map(|e| e.to_string()).unwrap_or_default();
            st.facts.see_retry(&error);
        }
        _ => {}
    }
    out
}

/// Parses one Codex rollout JSONL record into observer envelopes.
pub fn parse_codex(rec: &Value, session: &str, route: &Route, st: &mut TurnState) -> Vec<Envelope> {
    let mut out = Vec::new();
    let ts = rec
        .get("timestamp")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let p = rec.get("payload").cloned().unwrap_or(Value::Null);
    if ts.is_empty() {
        return out;
    }
    let pty = p.get("type").and_then(Value::as_str).unwrap_or_default();
    if st.turn.is_none() && pty != "task_started" && pty != "task_complete" {
        if let Some(t) = p.get("turn_id").and_then(Value::as_str) {
            begin(st, t, ts);
            out.push(envelope(
                "turn_started",
                ts,
                route,
                session,
                t,
                json!({"adopted": true}),
            ));
        }
    }
    match (
        rec.get("type").and_then(Value::as_str).unwrap_or_default(),
        pty,
    ) {
        ("event_msg", "task_started") => {
            let Some(turn) = p["turn_id"].as_str() else {
                return out;
            };
            begin(st, turn, ts);
            let mut e = envelope("turn_started", ts, route, session, turn, json!({}));
            e.started_at = Some(ts.to_string());
            out.push(e);
        }
        ("response_item", "message") => {
            let text = p["content"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|c| c["text"].as_str())
                        .collect::<Vec<_>>()
                        .join("\n")
                })
                .unwrap_or_default();
            match p["role"].as_str() {
                Some("user") => st.facts.see_prompt(&text),
                Some("assistant") => st.facts.see_text(&text),
                _ => {}
            }
        }
        ("event_msg", "task_complete") => {
            let turn = p["turn_id"]
                .as_str()
                .map(str::to_string)
                .or_else(|| st.turn.clone());
            if let Some(turn) = turn {
                if let Some(t) = p["last_agent_message"].as_str() {
                    st.facts.see_text(t);
                }
                out.push(end(
                    "turn_completed",
                    ts,
                    route,
                    session,
                    &turn,
                    json!({"outcome": "completed", "durationMs": p["duration_ms"]}),
                    st,
                    None,
                ));
            }
            st.turn = None;
        }
        ("event_msg", "turn_aborted") => {
            if let Some(turn) = st.turn.take() {
                out.push(end(
                    "turn_completed",
                    ts,
                    route,
                    session,
                    &turn,
                    json!({"outcome": "cancelled"}),
                    st,
                    None,
                ));
            }
        }
        ("event_msg", "error") | ("event_msg", "stream_error") => {
            if let Some(turn) = st.turn.take() {
                let msg = p["message"].as_str().unwrap_or("error");
                out.push(end(
                    "turn_error",
                    ts,
                    route,
                    session,
                    &turn,
                    json!({"error": crate::frame::scrub(msg)}),
                    st,
                    Some(msg),
                ));
            }
        }
        ("turn_context", _) => {
            if let Some(m) = p.get("model").and_then(Value::as_str) {
                st.facts.see_model(m);
            }
        }
        ("event_msg", "token_count") => {
            let info = &p["info"];
            let total = info["total_token_usage"]["total_tokens"].as_u64();
            let last = &info["last_token_usage"];
            if st.turn.is_some() && last.is_object() && (total.is_none() || total != st.codex_total)
            {
                st.codex_total = total;
                let n = |k: &str| last.get(k).and_then(Value::as_u64).unwrap_or(0);
                st.facts.see_usage(Tokens {
                    input: n("input_tokens"),
                    output: n("output_tokens"),
                    cache_read: n("cached_input_tokens"),
                    cache_write: n("cache_write_input_tokens"),
                });
            }
        }
        ("event_msg", "item_completed") => {
            let item = &p["item"];
            if st.turn.is_some()
                && item["type"] == "DynamicToolCall"
                && item["tool"].as_str().is_some_and(crate::dash::is_send)
            {
                st.facts.posts = st.facts.posts.saturating_add(1);
            }
        }
        ("response_item", "custom_tool_call")
        | ("response_item", "function_call")
        | ("response_item", "local_shell_call") => {
            let Some(turn) = st.turn.clone() else {
                return out;
            };
            let id = p["call_id"].as_str().unwrap_or_default();
            let name = p["name"].as_str().unwrap_or(if pty == "local_shell_call" {
                "local_shell"
            } else {
                "tool"
            });
            let input = p
                .get("input")
                .or_else(|| p.get("arguments"))
                .or_else(|| p.get("action"))
                .cloned()
                .unwrap_or(Value::Null);
            st.facts.see_tool(name);
            record_tool_name(st, id, name);
            out.push(envelope(
                "acp_read",
                ts,
                route,
                session,
                &turn,
                tool_update(session, id, Some(name), "pending", Some(&input), None),
            ));
        }
        ("response_item", "custom_tool_call_output")
        | ("response_item", "function_call_output") => {
            let Some(turn) = st.turn.clone() else {
                return out;
            };
            let id = p["call_id"].as_str().unwrap_or_default();
            let output = p.get("output").cloned();
            let name = st.names.remove(id);
            out.push(envelope(
                "acp_read",
                ts,
                route,
                session,
                &turn,
                tool_update(
                    session,
                    id,
                    name.as_deref(),
                    "completed",
                    None,
                    output.as_ref(),
                ),
            ));
        }
        _ => {}
    }
    out
}

/// Parses one Goose SQLite message row into observer envelopes.
pub fn parse_goose(
    row_id: i64,
    role: &str,
    created: i64,
    content: &Value,
    session: &str,
    route: &Route,
    st: &mut TurnState,
) -> Vec<Envelope> {
    let mut out = Vec::new();
    let ts = unix_rfc3339(created);
    let items = content.as_array().cloned().unwrap_or_default();
    let has = |t: &str| items.iter().any(|i| i["type"] == t);
    let tooling = has("toolRequest") || has("toolResponse");
    if role == "assistant" && has("error") {
        let message = items
            .iter()
            .filter(|i| i["type"] == "error")
            .filter_map(|i| i["message"].as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let turn = match st.turn.clone() {
            Some(t) => t,
            None => {
                let t = format!("{session}:{row_id}");
                begin(st, &t, &ts);
                out.push(envelope(
                    "turn_started",
                    &ts,
                    route,
                    session,
                    &t,
                    json!({"adopted": true}),
                ));
                t
            }
        };
        out.push(end(
            "turn_error",
            &ts,
            route,
            session,
            &turn,
            json!({"error": crate::frame::scrub(&message)}),
            st,
            Some(&message),
        ));
        st.turn = None;
        return out;
    }
    if st.turn.is_none() && tooling {
        let turn = format!("{session}:{row_id}");
        begin(st, &turn, &ts);
        out.push(envelope(
            "turn_started",
            &ts,
            route,
            session,
            &turn,
            json!({"adopted": true}),
        ));
    }
    match role {
        "user" if has("toolResponse") => {
            let Some(turn) = st.turn.clone() else {
                return out;
            };
            for i in items.iter().filter(|i| i["type"] == "toolResponse") {
                let id = i["id"].as_str().unwrap_or_default();
                let ok = i["toolResult"]["status"] == "success"
                    && i["toolResult"]["value"]["isError"] != true;
                if !ok {
                    st.facts.last_tool_failed = true;
                }
                let output = text_of(&i["toolResult"]["value"]["content"]).map(Value::String);
                let name = st.names.remove(id);
                out.push(envelope(
                    "acp_read",
                    &ts,
                    route,
                    session,
                    &turn,
                    tool_update(
                        session,
                        id,
                        name.as_deref(),
                        if ok { "completed" } else { "failed" },
                        None,
                        output.as_ref(),
                    ),
                ));
            }
        }
        "user" if has("text") => {
            if !(st.prompt_open && st.turn.is_some()) {
                let turn = format!("{session}:{row_id}");
                begin(st, &turn, &ts);
                let mut e = envelope("turn_started", &ts, route, session, &turn, json!({}));
                e.started_at = Some(ts.clone());
                out.push(e);
            }
            st.prompt_open = true;
            if let Some(t) = text_of(content) {
                st.facts.see_prompt(&t);
            }
        }
        "assistant" => {
            st.prompt_open = false;
            let Some(turn) = st.turn.clone() else {
                return out;
            };
            if let Some(t) = text_of(content) {
                st.facts.see_text(&t);
            }
            for i in items.iter().filter(|i| i["type"] == "toolRequest") {
                let id = i["id"].as_str().unwrap_or_default();
                let call = &i["toolCall"]["value"];
                let name = call["name"].as_str().unwrap_or("tool");
                st.facts.see_tool(name);
                record_tool_name(st, id, name);
                out.push(envelope(
                    "acp_read",
                    &ts,
                    route,
                    session,
                    &turn,
                    tool_update(
                        session,
                        id,
                        Some(name),
                        "pending",
                        Some(&call["arguments"]),
                        None,
                    ),
                ));
            }
            if !has("toolRequest") && has("text") {
                out.push(end(
                    "turn_completed",
                    &ts,
                    route,
                    session,
                    &turn,
                    json!({"outcome": "completed"}),
                    st,
                    None,
                ));
                st.turn = None;
            }
        }
        _ => {}
    }
    out
}

// ---------------------------------------------------------------------------
// Antigravity CLI runs teed by agy-gemini-shim: one JSONL file per run, a
// `shim_header` line, raw agy stream-json wrapped as `{ts, event:"agy", agy}`,
// and a closing `shim_exit` line.

/// Routing parsed from a run file's `shim_header` line.
#[derive(Debug, Clone, PartialEq)]
pub struct AgyRun {
    pub route: Route,
    pub pid: Option<u32>,
}

fn hex_lower(v: &Value, len: usize) -> Option<String> {
    v.as_str()
        .filter(|s| s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase)
}

/// Reads a run's header; `None` for anything that is not a well-formed header.
pub fn agy_header(rec: &Value) -> Option<AgyRun> {
    if rec["event"] != "shim_header" {
        return None;
    }
    let seat = hex_lower(&rec["seat"], 64)?;
    let channel = rec["channel"]
        .as_str()
        .filter(|c| is_uuid(c))
        .map(str::to_string);
    Some(AgyRun {
        route: Route {
            seat,
            channel,
            thread_root: hex_lower(&rec["thread_root"], 64),
        },
        pid: rec["pid"].as_u64().and_then(|p| u32::try_from(p).ok()),
    })
}

/// Rebuilds just enough prompt shape for `dash::classify` from the header's
/// `context` text and the list of sections the prompt carried.
fn agy_prompt_stub(rec: &Value) -> String {
    let mut text = String::new();
    if let Some(ctx) = rec["context"].as_str() {
        text.push_str(&format!("<context>\n{ctx}\n</context>\n"));
    }
    for name in rec["sections"].as_array().into_iter().flatten() {
        if let Some(n) = name.as_str().filter(|n| *n != "context") {
            text.push_str(&format!("<{n}>\n\n</{n}>\n"));
        }
    }
    text
}

/// Buzz MCP calls may arrive as agy's generic `call_mcp_tool`; name them like
/// the other harnesses do so posts are counted.
fn agy_tool_name(update: &Value) -> String {
    let name = update["tool_name"]
        .as_str()
        .or_else(|| update["tool_info"]["name"].as_str())
        .unwrap_or("tool");
    let params = &update["tool_info"]["parameters"];
    let pick = |keys: &[&str]| {
        keys.iter()
            .find_map(|k| params[*k].as_str())
            .map(str::to_string)
    };
    if name == "call_mcp_tool" {
        if let Some(tool) = pick(&["ToolName", "toolName", "tool_name", "Name", "name"]) {
            let server = pick(&[
                "ServerName",
                "serverName",
                "server_name",
                "Server",
                "server",
            ])
            .unwrap_or_else(|| "mcp".into());
            return format!("{server}__{tool}");
        }
    }
    name.to_string()
}

fn agy_tokens(usage: &Value) -> Option<Tokens> {
    if !usage.is_object() {
        return None;
    }
    let n = |k: &str| usage[k].as_u64().unwrap_or(0);
    Some(Tokens {
        input: n("input_tokens") + n("cache_read_tokens"),
        output: n("output_tokens"),
        cache_read: n("cache_read_tokens"),
        cache_write: 0,
    })
}

fn agy_fail(
    ts: &str,
    route: &Route,
    run: &str,
    turn: &str,
    st: &mut TurnState,
    message: &str,
) -> Envelope {
    let e = end(
        "turn_error",
        ts,
        route,
        run,
        turn,
        json!({"error": crate::frame::scrub(message)}),
        st,
        Some(message),
    );
    st.turn = None;
    st.agy_text.clear();
    e
}

/// Parses one line of an agy run file. `run` is the file stem: it is both the
/// session and the turn id, so concurrent runs never share a turn.
pub fn parse_agy(rec: &Value, run: &str, route: &Route, st: &mut TurnState) -> Vec<Envelope> {
    let mut out = Vec::new();
    let ts = rec["ts"].as_str().unwrap_or_default().to_string();
    if ms(&ts).is_none() {
        return out;
    }
    match rec["event"].as_str() {
        Some("shim_header") => {
            if st.turn.is_some() {
                return out;
            }
            begin(st, run, &ts);
            st.facts.see_prompt(&agy_prompt_stub(rec));
            let mut e = envelope("turn_started", &ts, route, run, run, json!({}));
            e.started_at = Some(ts.clone());
            out.push(e);
        }
        Some("agy") => {
            let Some(turn) = st.turn.clone() else {
                return out;
            };
            let a = &rec["agy"];
            match a["event"].as_str() {
                Some("init") => {
                    if let Some(m) = a["init"]["model"].as_str() {
                        st.facts.see_model(m);
                    }
                }
                Some("step_update") => {
                    let u = &a["step_update"];
                    match u["step_type"].as_str() {
                        Some("tool") => {
                            let id = format!("{run}:{}", u["step_index"]);
                            let state = u["state"].as_str().unwrap_or_default();
                            if !st.names.contains_key(&id) {
                                let name = agy_tool_name(u);
                                st.facts.see_tool(&name);
                                record_tool_name(st, &id, &name);
                                out.push(envelope(
                                    "acp_read",
                                    &ts,
                                    route,
                                    run,
                                    &turn,
                                    tool_update(
                                        run,
                                        &id,
                                        Some(&name),
                                        "pending",
                                        Some(&u["tool_info"]["parameters"]),
                                        None,
                                    ),
                                ));
                            }
                            if state != "ACTIVE" && state != "PENDING" {
                                let ok = state == "DONE" && u["tool_info"]["error"].is_null();
                                if !ok {
                                    st.facts.last_tool_failed = true;
                                }
                                let name = st.names.remove(&id);
                                let output = match &u["tool_info"]["output"] {
                                    Value::Null => None,
                                    v => Some(v.clone()),
                                };
                                out.push(envelope(
                                    "acp_read",
                                    &ts,
                                    route,
                                    run,
                                    &turn,
                                    tool_update(
                                        run,
                                        &id,
                                        name.as_deref(),
                                        if ok { "completed" } else { "failed" },
                                        None,
                                        output.as_ref(),
                                    ),
                                ));
                            }
                        }
                        Some("agent_response") => {
                            if let Some(d) = u["text_delta"].as_str() {
                                if st.agy_text.len() < 64 * 1024 {
                                    st.agy_text.push_str(d);
                                }
                            }
                            if u["state"] == "DONE" {
                                let text = std::mem::take(&mut st.agy_text);
                                st.facts.see_text(&text);
                            }
                        }
                        _ => {}
                    }
                }
                Some("result") => {
                    let r = &a["result"];
                    if let Some(t) = agy_tokens(&r["usage"]) {
                        st.facts.see_usage(t);
                    }
                    if let Some(text) = r["response"].as_str() {
                        st.facts.see_text(text);
                    }
                    let status = r["status"].as_str().unwrap_or("SUCCESS");
                    if status == "SUCCESS" {
                        out.push(end(
                            "turn_completed",
                            &ts,
                            route,
                            run,
                            &turn,
                            json!({"outcome": "completed"}),
                            st,
                            None,
                        ));
                        st.turn = None;
                        st.agy_text.clear();
                    } else {
                        let message = r["error"]
                            .as_str()
                            .or_else(|| r["error"]["message"].as_str())
                            .map(str::to_string)
                            .unwrap_or_else(|| format!("agy result {status}"));
                        out.push(agy_fail(&ts, route, run, &turn, st, &message));
                    }
                }
                Some("error") => {
                    let message = a["message"]
                        .as_str()
                        .or_else(|| a["error"]["message"].as_str())
                        .or_else(|| a["error"].as_str())
                        .unwrap_or("Antigravity CLI reported an error")
                        .to_string();
                    out.push(agy_fail(&ts, route, run, &turn, st, &message));
                }
                _ => {}
            }
        }
        Some("shim_exit") => {
            if let Some(turn) = st.turn.clone() {
                let message = rec["error"]
                    .as_str()
                    .unwrap_or("agy exited without a result")
                    .to_string();
                out.push(agy_fail(&ts, route, run, &turn, st, &message));
            }
        }
        _ => {}
    }
    out
}

/// Ends a run whose shim process died without writing `shim_exit`.
pub fn agy_orphaned(run: &str, route: &Route, st: &mut TurnState, ts: &str) -> Option<Envelope> {
    let turn = st.turn.clone()?;
    Some(agy_fail(
        ts,
        route,
        run,
        &turn,
        st,
        "agy-gemini-shim exited without a result",
    ))
}

/// Lists `.jsonl` files under `root` up to `depth` subdirectories deep.
pub fn transcripts(root: &Path, depth: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(dir) = std::fs::read_dir(root) else {
        return out;
    };
    for e in dir.flatten() {
        let p = e.path();
        if p.is_dir() && depth > 0 {
            out.extend(transcripts(&p, depth - 1));
        } else if p.extension().is_some_and(|x| x == "jsonl") {
            out.push(p);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route() -> Route {
        Route {
            seat: "s".into(),
            channel: Some("11111111-1111-4111-8111-111111111111".into()),
            thread_root: Some("a".repeat(64)),
        }
    }

    #[test]
    fn claude_turn_tool_and_end_clears_orphaned_tool_names() {
        let r = route();
        let mut st = TurnState::default();
        let recs = [
            json!({"type":"user","timestamp":"2026-12-01T12:00:00Z","promptId":"p1","message":{"content":"hi"}}),
            json!({"type":"assistant","timestamp":"2026-12-01T12:00:01Z","message":{"content":[{"type":"tool_use","id":"tu1","name":"Bash","input":{"command":"ls"}},{"type":"tool_use","id":"orphan","name":"Read","input":{}}],"stop_reason":"tool_use"}}),
            json!({"type":"user","timestamp":"2026-12-01T12:00:02Z","promptId":"p1","message":{"content":[{"type":"tool_result","tool_use_id":"tu1","content":"ok"}]}}),
            json!({"type":"assistant","timestamp":"2026-12-01T12:00:03Z","message":{"content":[{"type":"text","text":"done"}],"stop_reason":"end_turn"}}),
        ];
        let evs: Vec<Envelope> = recs
            .iter()
            .flat_map(|x| parse_claude(x, "sess", &r, &mut st))
            .collect();
        assert_eq!(evs.last().unwrap().kind, "turn_completed");
        assert!(
            st.names.is_empty(),
            "orphaned tool IDs must clear on turn end"
        );
    }

    #[test]
    fn claude_routes_reads_both_stock_and_subscription_formats() {
        let dir = tempfile::tempdir().unwrap();
        let seat_a = "a".repeat(64);
        let seat_b = "b".repeat(64);
        let ch = "11111111-1111-4111-8111-111111111111";
        std::fs::write(
            dir.path()
                .join(format!("buzz.claude-code.sessions.v1%3A{seat_a}")),
            json!({ ch: { "id": "stock-sess" } }).to_string(),
        )
        .unwrap();
        let sub_key = format!(
            "kvncrw.buzz-claude-subscription/session/v1/[\"{seat_b}\",\"wss://relay.example.invalid\",\"{ch}\"]"
        );
        std::fs::write(
            dir.path().join("~sub.json"),
            json!({ "key": sub_key, "value": "{\"id\":\"sub-sess\"}" }).to_string(),
        )
        .unwrap();
        let routes = claude_routes(dir.path());
        assert_eq!(routes["stock-sess"].seat, seat_a);
        assert_eq!(routes["sub-sess"].seat, seat_b);
    }

    #[test]
    fn conversation_split_validates_uuid_and_hex64() {
        let root = "b".repeat(64);
        assert_eq!(
            split_conversation(&format!("11111111-1111-4111-8111-111111111111/{root}")),
            (
                Some("11111111-1111-4111-8111-111111111111".into()),
                Some(root)
            )
        );
        assert_eq!(split_conversation("not-a-channel"), (None, None));
    }

    fn agy_lines(run_pid: u32, tool_ok: bool, result: Value) -> Vec<Value> {
        vec![
            json!({"ts":"2026-12-02T20:00:00.000Z","event":"shim_header","v":1,"run":"r","pid":run_pid,
                "seat":"E".repeat(64),"channel":"11111111-1111-4111-8111-111111111111","thread_root":"b".repeat(64),
                "context":"Scope: thread\nChannel: buzz-agent-fleet (#11111111-1111-4111-8111-111111111111)","sections":["context","mention","buzz-event"]}),
            json!({"ts":"2026-12-02T20:00:00.100Z","event":"agy","agy":{"event":"init","conversation_id":"c","init":{"model":"gemini-4-neon-high"}}}),
            json!({"ts":"2026-12-02T20:00:05.000Z","event":"agy","agy":{"event":"step_update","step_update":{"step_index":2,"state":"ACTIVE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"date -u"}}}}}),
            json!({"ts":"2026-12-02T20:00:05.100Z","event":"agy","agy":{"event":"step_update","step_update":{"step_index":2,"state":if tool_ok {"DONE"} else {"ERROR"},"step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"date -u"},"output":"Thu Dec  3"}}}}),
            json!({"ts":"2026-12-02T20:00:06.000Z","event":"agy","agy":{"event":"step_update","step_update":{"step_index":3,"state":"DONE","step_type":"tool","tool_name":"call_mcp_tool","tool_info":{"name":"call_mcp_tool","parameters":{"ServerName":"buzz","ToolName":"send","Arguments":{"text":"hi"}},"output":"sent"}}}}),
            json!({"ts":"2026-12-02T20:00:07.000Z","event":"agy","agy":{"event":"step_update","step_update":{"step_index":5,"state":"ACTIVE","step_type":"agent_response","text_delta":"Posted the "}}}),
            json!({"ts":"2026-12-02T20:00:07.500Z","event":"agy","agy":{"event":"step_update","step_update":{"step_index":5,"state":"DONE","step_type":"agent_response","text_delta":"fleet report."}}}),
            json!({"ts":"2026-12-02T20:00:19.000Z","event":"agy","agy":{"event":"result","result":result}}),
            json!({"ts":"2026-12-02T20:00:19.100Z","event":"shim_exit","code":0,"signal":null,"error":null}),
        ]
    }

    fn replay(lines: &[Value], run: &str) -> Vec<Envelope> {
        let header = agy_header(&lines[0]).expect("header");
        let mut st = TurnState::default();
        lines
            .iter()
            .flat_map(|l| parse_agy(l, run, &header.route, &mut st))
            .collect()
    }

    #[test]
    fn agy_run_is_one_live_turn_with_tools_real_work_and_final_text() {
        let ok = json!({"status":"SUCCESS","response":"Posted the fleet report.","usage":{"input_tokens":100,"output_tokens":20,"cache_read_tokens":50}});
        let envs = replay(&agy_lines(1, true, ok), "run-a");
        let kinds: Vec<&str> = envs.iter().map(|e| e.kind.as_str()).collect();
        assert_eq!(
            kinds,
            [
                "turn_started",
                "acp_read",
                "acp_read",
                "acp_read",
                "acp_read",
                "turn_completed"
            ]
        );
        // The tool call is published at its own timestamp, not at turn end.
        assert_eq!(envs[1].timestamp, "2026-12-02T20:00:05.000Z");
        assert_eq!(envs[1].payload["params"]["update"]["status"], "pending");
        assert_eq!(envs[2].payload["params"]["update"]["status"], "completed");
        assert!(envs.iter().all(|e| e.turn_id.as_deref() == Some("run-a")));
        assert_eq!(
            envs[0].channel_id.as_deref(),
            Some("11111111-1111-4111-8111-111111111111")
        );
        assert_eq!(envs[0].payload["threadRootEventId"], "b".repeat(64));
        let end = envs.last().unwrap();
        let d = &end.payload["dash"];
        assert_eq!(d["result"], "ok");
        assert_eq!(d["tools"], 2);
        assert_eq!(d["posts"], 1);
        assert_eq!(d["workMs"], 19_000);
        assert_eq!(d["model"], "gemini-4-neon-high");
        assert_eq!(d["medium"], "channel");
        assert_eq!(d["tokIn"], 150);
        assert!(end
            .summarize
            .as_ref()
            .unwrap()
            .input
            .contains("Posted the fleet report."));
    }

    #[test]
    fn agy_failure_ends_the_turn_as_failed() {
        let failed = json!({"status":"ERROR","error":{"message":"RESOURCE_EXHAUSTED quota"}});
        let envs = replay(&agy_lines(1, false, failed), "run-f");
        let end = envs.last().unwrap();
        assert_eq!(end.kind, "turn_error");
        assert_eq!(end.payload["dash"]["result"], "fail");
        assert_eq!(
            envs.iter().filter(|e| e.kind.starts_with("turn_")).count(),
            2
        );

        // agy died without a result line: the shim_exit closes the turn as failed.
        let mut lines = agy_lines(1, true, json!({}));
        lines.remove(7);
        lines[7] = json!({"ts":"2026-12-02T20:00:19.100Z","event":"shim_exit","code":1,"signal":null,"error":"agy failed: exit code 1"});
        let envs = replay(&lines, "run-x");
        assert_eq!(envs.last().unwrap().kind, "turn_error");
        assert_eq!(envs.last().unwrap().payload["dash"]["workMs"], 19_100);

        // The shim was killed before shim_exit: the bridge closes it as orphaned.
        let header = agy_header(&lines[0]).unwrap();
        let mut st = TurnState::default();
        for l in &lines[..4] {
            parse_agy(l, "run-k", &header.route, &mut st);
        }
        let e = agy_orphaned("run-k", &header.route, &mut st, "2026-12-02T20:01:00.000Z").unwrap();
        assert_eq!(e.kind, "turn_error");
        assert!(st.turn.is_none());
        assert!(
            agy_orphaned("run-k", &header.route, &mut st, "2026-12-02T20:01:01.000Z").is_none()
        );
    }

    #[test]
    fn concurrent_agy_runs_stay_separate_turns() {
        let ok = json!({"status":"SUCCESS","response":"done"});
        let a = agy_lines(135100, true, ok.clone());
        let b = agy_lines(164759, true, ok);
        let header = agy_header(&a[0]).unwrap();
        let (mut sa, mut sb) = (TurnState::default(), TurnState::default());
        let mut envs = Vec::new();
        // Interleave the two files line by line, as two live runs would be read.
        for (la, lb) in a.iter().zip(b.iter()) {
            envs.extend(parse_agy(la, "run-1", &header.route, &mut sa));
            envs.extend(parse_agy(lb, "run-2", &header.route, &mut sb));
        }
        for run in ["run-1", "run-2"] {
            let mine: Vec<_> = envs
                .iter()
                .filter(|e| e.turn_id.as_deref() == Some(run))
                .collect();
            assert_eq!(mine.first().unwrap().kind, "turn_started");
            assert_eq!(mine.last().unwrap().kind, "turn_completed");
            assert_eq!(mine.last().unwrap().payload["dash"]["tools"], 2);
            assert!(mine.iter().all(|e| e.session_id.as_deref() == Some(run)));
        }
    }

    #[test]
    fn no_secret_reaches_the_frame_from_an_agy_run() {
        let bearer = "Bearer SUPERSECRETBUZZTOKEN0123456789";
        let gemini = r#"{"access_token":"ya29.a0AfB_byCsecretAccessToken1234567890","refresh_token":"1//0gSecretRefreshToken1234567890abc","client_secret":"GOCSPX-secretclient"}"#;
        let mut lines = agy_lines(
            1,
            true,
            json!({"status":"SUCCESS","response":format!("token {bearer}")}),
        );
        lines[2]["agy"]["step_update"]["tool_info"]["parameters"] = json!({"CommandLine": format!("curl -H 'Authorization: {bearer}' http://127.0.0.1/mcp; cat ~/.gemini/oauth_creds.json")});
        lines[3]["agy"]["step_update"]["tool_info"]["output"] = Value::String(gemini.into());
        lines[4]["agy"]["step_update"]["tool_info"]["parameters"]["Arguments"] =
            json!({"headers": {"Authorization": bearer}});
        let envs = replay(&lines, "run-s");
        let text = crate::frame::seal(&envs).unwrap().to_string();
        for needle in [
            "SUPERSECRETBUZZTOKEN",
            "ya29.a0AfB",
            "SecretRefreshToken",
            "GOCSPX-secretclient",
        ] {
            assert!(!text.contains(needle), "leaked {needle}");
        }
    }

    #[test]
    fn agy_header_requires_a_seat_pubkey() {
        assert!(agy_header(&json!({"event":"shim_header","seat":null})).is_none());
        assert!(agy_header(&json!({"event":"agy","seat":"e".repeat(64)})).is_none());
        let h = agy_header(
            &json!({"event":"shim_header","seat":"E".repeat(64),"channel":"nope","pid":7}),
        )
        .unwrap();
        assert_eq!(h.route.seat, "e".repeat(64));
        assert_eq!(h.route.channel, None);
        assert_eq!(h.pid, Some(7));
    }
}
