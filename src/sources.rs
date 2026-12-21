//! Fail-closed transcript tailers for Claude Code, Codex, and Goose seats.
//! Unrecognized records are skipped rather than guessed at.

use crate::dash::{self, Pending, Tokens, TurnFacts};
use crate::frame::{tool_update, Envelope};
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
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
    st.goose_final_ids.clear();
    st.goose_final_at = None;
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
    st.goose_final_ids.clear();
    st.goose_final_at = None;
    st.agy_pending.clear();
    st.agy_last_planner = false;
    st.agy_last_error = false;
    st.agy_last_tool_result = false;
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

/// Codex sessions (`threadId -> Route`) from `buzz.codex.sessions.v{20,21,22}:<relay>:<owner>:<seat>`.
pub fn codex_routes(state_dir: &Path) -> HashMap<String, Route> {
    let mut out = HashMap::new();
    let Ok(dir) = std::fs::read_dir(state_dir) else {
        return out;
    };
    // Upgrades leave older maps behind. Read the newest format last so its
    // route wins even when directory iteration returns older files later.
    let mut files: Vec<_> = dir
        .flatten()
        .filter_map(|entry| {
            let name = percent_decode(&entry.file_name().to_string_lossy());
            let (version, rest) = name.strip_prefix("buzz.codex.sessions.")?.split_once(':')?;
            match version {
                "v20" | "v21" | "v22" => Some((version.to_owned(), rest.to_owned(), entry.path())),
                _ => None,
            }
        })
        .collect();
    files.sort_unstable();
    for (_, rest, path) in files {
        let Some(seat) = rest.rsplit(':').next().filter(|s| is_hex64(s)) else {
            continue;
        };
        let Ok(text) = std::fs::read_to_string(path) else {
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
    /// Antigravity tool calls issued by the last planner row, awaiting results.
    pub agy_pending: VecDeque<(String, String)>,
    /// Last recognized agy row can close a run only when it is a planner.
    pub agy_last_planner: bool,
    /// A trailing model error must remain a failed run.
    pub agy_last_error: bool,
    /// A resolved tool batch is still mid-turn while agy prepares its next planner row.
    pub agy_last_tool_result: bool,
    /// Timestamp of the last agy row of the open turn: a dead run's end.
    pub agy_last: Option<String>,
    /// Goose `send`/`reply_in_subthread` tool call IDs marked `final: true`.
    pub goose_final_ids: HashSet<String>,
    /// Timestamp of the last row after a succeeded Goose `final: true` message
    /// tool response. Stays armed through follow-up tool calls (readback,
    /// memory writes) and refreshes to each follow-up row's timestamp until the
    /// turn closes on closing assistant text, next user prompt, or idle grace.
    pub goose_final_at: Option<String>,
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
                let was_final = st.goose_final_ids.remove(id);
                if (was_final && ok) || st.goose_final_at.is_some() {
                    st.goose_final_at = Some(ts.clone());
                }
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
                if st.goose_final_at.is_some() {
                    if let Some(done) = close_goose_final(session, route, st) {
                        out.push(done);
                    }
                }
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
            if st.goose_final_at.is_some() {
                st.goose_final_at = Some(ts.clone());
            }
            if let Some(t) = text_of(content) {
                st.facts.see_text(&t);
            }
            for i in items.iter().filter(|i| i["type"] == "toolRequest") {
                let id = i["id"].as_str().unwrap_or_default();
                let call = &i["toolCall"]["value"];
                let name = call["name"].as_str().unwrap_or("tool");
                st.facts.see_tool(name);
                record_tool_name(st, id, name);
                if !id.is_empty()
                    && dash::is_send(name)
                    && call["arguments"].get("final").and_then(Value::as_bool) == Some(true)
                    && st.goose_final_ids.len() < MAX_TURN_TOOL_NAMES
                {
                    st.goose_final_ids.insert(id.to_string());
                }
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

/// Closes an open Goose turn whose `send`/`reply_in_subthread` with `final: true`
/// succeeded and received no follow-up rows.
pub fn close_goose_final(session: &str, route: &Route, st: &mut TurnState) -> Option<Envelope> {
    let turn = st.turn.clone()?;
    let ts = st.goose_final_at.take()?;
    let env = end(
        "turn_completed",
        &ts,
        route,
        session,
        &turn,
        json!({"outcome": "completed"}),
        st,
        None,
    );
    st.turn = None;
    Some(env)
}

// ---------------------------------------------------------------------------
// Antigravity CLI conversation transcripts:
// `<brain>/<conversation>/.system_generated/logs/transcript.jsonl`, one row per
// completed step. Rows are untrusted: only the fields read below are used, and
// every string that reaches a frame goes through the scrubber.

/// The Buzz `<context>` lines of a prompt, or `None` if the block is absent or
/// was cut off by agy's field truncation.
fn context_block(text: &str) -> Option<&str> {
    let start = if text.starts_with("<context>\n") {
        "<context>\n".len()
    } else {
        text.find("\n<context>\n")? + "\n<context>\n".len()
    };
    let end = text[start..].find("\n</context>")? + start;
    Some(&text[start..end])
}

fn hex64_lower(s: &str) -> Option<String> {
    let s = s.trim();
    is_hex64(s).then(|| s.to_ascii_lowercase())
}

/// Seat and conversation of an agy USER_INPUT. The seat comes from the context
/// block's `Agent:` line, else the first prompt's `<identity>` line
/// (`You are X (pubkey <hex>).`). The caller still checks the seat is an
/// Antigravity seat it serves.
pub fn agy_user_route(content: &str) -> Option<Route> {
    let ctx = context_block(content);
    let line = |key: &str| {
        ctx.and_then(|c| {
            c.lines()
                .find_map(|l| l.strip_prefix(key).map(|v| v.trim().to_string()))
        })
    };
    let seat = line("Agent:").and_then(|v| hex64_lower(&v)).or_else(|| {
        let start = content.find("\n<identity>\n")? + "\n<identity>\n".len();
        let end = content[start..].find("\n</identity>")? + start;
        let body = &content[start..end];
        let at = body.find("(pubkey ")? + "(pubkey ".len();
        body.get(at..at + 64).and_then(hex64_lower)
    })?;
    let channel = line("Channel:").and_then(|v| {
        let open = v.rfind("(#")? + 2;
        let close = v[open..].find(')')? + open;
        Some(v[open..close].to_string()).filter(|c| is_uuid(c))
    });
    let thread_root = line("Thread root:").and_then(|v| hex64_lower(&v));
    Some(Route {
        seat,
        channel,
        thread_root,
    })
}

/// agy stores tool arguments as JSON-encoded strings (`"buzz"`).
fn agy_arg(args: &Value, key: &str) -> Option<String> {
    let raw = args[key].as_str()?;
    Some(
        serde_json::from_str::<String>(raw)
            .unwrap_or_else(|_| raw.to_string())
            .trim()
            .to_string(),
    )
    .filter(|s| !s.is_empty() && s.len() <= 64)
}

/// `call_mcp_tool` is named `<server>__<tool>` like Goose names MCP tools, so
/// Buzz posts (`buzz__send`) are counted.
fn agy_tool_name(call: &Value) -> String {
    let name = call["name"].as_str().unwrap_or("tool");
    if name == "call_mcp_tool" {
        if let Some(tool) = agy_arg(&call["args"], "ToolName") {
            let server = agy_arg(&call["args"], "ServerName").unwrap_or_else(|| "mcp".into());
            return format!("{server}__{tool}");
        }
    }
    name.to_string()
}

fn agy_ts(row: &Value) -> Option<String> {
    let ts = row["created_at"].as_str()?;
    ms(ts).map(|_| ts.to_string())
}

/// Closes an open agy turn as failed (a turn with no final response).
pub fn agy_abandon(
    conv: &str,
    route: &Route,
    st: &mut TurnState,
    ts: &str,
    why: &str,
) -> Option<Envelope> {
    let turn = st.turn.clone()?;
    st.agy_pending.clear();
    st.agy_last = None;
    let e = end(
        "turn_error",
        ts,
        route,
        conv,
        &turn,
        json!({"error": why}),
        st,
        Some(why),
    );
    st.turn = None;
    Some(e)
}

/// Closes an ended agy run. A terminal planner with no outstanding tool
/// results is a valid completion even when agy emits blank output.
pub fn agy_finish(
    conv: &str,
    route: &Route,
    st: &mut TurnState,
    ts: &str,
    why: &str,
) -> Option<Envelope> {
    if st.agy_last_planner && !st.agy_last_error && st.agy_pending.is_empty() {
        let turn = st.turn.clone()?;
        st.agy_last = None;
        let e = end(
            "turn_completed",
            ts,
            route,
            conv,
            &turn,
            json!({"outcome": "completed"}),
            st,
            None,
        );
        st.turn = None;
        Some(e)
    } else {
        agy_abandon(conv, route, st, ts, why)
    }
}

/// Parses one agy transcript row. `prompt` is the USER_INPUT text to classify
/// (from the untruncated transcript when available). The turn id is
/// `<conversation>:<USER_INPUT step>`, so concurrent conversations never share
/// a turn.
pub fn parse_agy(
    row: &Value,
    conv: &str,
    route: &Route,
    prompt: Option<&str>,
    st: &mut TurnState,
) -> Vec<Envelope> {
    let mut out = Vec::new();
    let Some(ts) = agy_ts(row) else {
        return out;
    };
    let step = row["step_index"].as_u64().unwrap_or(0);
    let kind = row["type"].as_str().unwrap_or_default();
    let status = row["status"].as_str().unwrap_or_default();
    if kind == "USER_INPUT" {
        // The previous run died silently: it ended at its last row.
        let ended = st.agy_last.clone().unwrap_or_else(|| ts.clone());
        if let Some(e) = agy_abandon(
            conv,
            route,
            st,
            &ended,
            "agy run ended without a final response",
        ) {
            out.push(e);
        }
        let turn = format!("{conv}:{step}");
        begin(st, &turn, &ts);
        st.agy_last = Some(ts.clone());
        if let Some(p) = prompt {
            st.facts.see_prompt(p);
        }
        let mut e = envelope("turn_started", &ts, route, conv, &turn, json!({}));
        e.started_at = Some(ts.clone());
        out.push(e);
        return out;
    }
    if !matches!(kind, "PLANNER_RESPONSE" | "GENERIC" | "ERROR_MESSAGE") {
        return out;
    }
    // Mid-run pickup is safe only when a planner row has tool calls that can
    // establish an active turn. Final/error rows without a USER_INPUT must not
    // create standalone zero-tool turns.
    let adoptable = kind == "PLANNER_RESPONSE"
        && row["tool_calls"]
            .as_array()
            .is_some_and(|calls| !calls.is_empty());
    if st.turn.is_none() && !adoptable {
        return out;
    }
    let turn = match st.turn.clone() {
        Some(t) => t,
        None => {
            // Picked up mid-run (bridge restart): adopt a turn from here.
            let t = format!("{conv}:{step}");
            begin(st, &t, &ts);
            out.push(envelope(
                "turn_started",
                &ts,
                route,
                conv,
                &t,
                json!({"adopted": true}),
            ));
            t
        }
    };
    st.agy_last = Some(ts.clone());
    st.agy_last_planner = kind == "PLANNER_RESPONSE";
    st.agy_last_error = kind == "ERROR_MESSAGE";
    st.agy_last_tool_result = false;
    match kind {
        "PLANNER_RESPONSE" => {
            if let Some(m) = row["model"].as_str() {
                st.facts.see_model(m);
            }
            let n = |k: &str| row[k].as_u64().unwrap_or(0);
            if row["input_tokens"].is_u64() || row["output_tokens"].is_u64() {
                st.facts.see_usage(Tokens {
                    input: n("input_tokens") + n("cache_read_tokens"),
                    output: n("output_tokens"),
                    cache_read: n("cache_read_tokens"),
                    cache_write: 0,
                });
            }
            let calls = row["tool_calls"].as_array().cloned().unwrap_or_default();
            for (i, call) in calls.iter().enumerate() {
                let id = format!("{conv}:{step}:{i}");
                let name = agy_tool_name(call);
                st.facts.see_tool(&name);
                if st.agy_pending.len() < MAX_TURN_TOOL_NAMES {
                    st.agy_pending.push_back((id.clone(), name.clone()));
                }
                out.push(envelope(
                    "acp_read",
                    &ts,
                    route,
                    conv,
                    &turn,
                    tool_update(conv, &id, Some(&name), "pending", Some(&call["args"]), None),
                ));
            }
            if calls.is_empty() {
                if let Some(t) = row["content"].as_str().filter(|t| !t.trim().is_empty()) {
                    st.facts.see_text(t);
                    st.agy_pending.clear();
                    out.push(end(
                        "turn_completed",
                        &ts,
                        route,
                        conv,
                        &turn,
                        json!({"outcome": "completed"}),
                        st,
                        None,
                    ));
                    st.turn = None;
                }
            }
        }
        "GENERIC" => {
            // Tool results follow their planner row in call order.
            let Some((id, name)) = st.agy_pending.pop_front() else {
                return out;
            };
            st.agy_last_tool_result = true;
            let ok = matches!(status, "DONE" | "RUNNING");
            if !ok {
                st.facts.last_tool_failed = true;
            }
            let output = row["error"]
                .as_str()
                .filter(|_| !ok)
                .or_else(|| row["content"].as_str())
                .map(|s| Value::String(s.to_string()));
            out.push(envelope(
                "acp_read",
                &ts,
                route,
                conv,
                &turn,
                tool_update(
                    conv,
                    &id,
                    Some(&name),
                    if ok { "completed" } else { "failed" },
                    None,
                    output.as_ref(),
                ),
            ));
        }
        "ERROR_MESSAGE" => {
            // agy retries the model call after these.
            let e = row["error"]
                .as_str()
                .or_else(|| row["content"].as_str())
                .unwrap_or("model error");
            st.facts.see_retry(e);
        }
        _ => {}
    }
    out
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

    #[test]
    fn codex_session_versions_prefer_current_and_ignore_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let seat = "a".repeat(64);
        for version in [22, 21, 20, 23] {
            let channel = format!("11111111-1111-4111-8111-1111111111{version}");
            let key = format!(r#"["{channel}"]"#);
            let shared = format!(r#"["{channel}","{}"]"#, "b".repeat(64));
            std::fs::write(
                dir.path().join(format!("buzz.codex.sessions.v{version}%3Ar%3Ao%3A{seat}")),
                serde_json::json!({key: {"threadId":version.to_string()},shared:{"threadId":"same"}}).to_string()
            ).unwrap();
        }
        let routes = codex_routes(dir.path());
        assert_eq!(routes.len(), 4);
        for version in ["20", "21", "22"] {
            assert_eq!(routes[version].seat, seat);
        }
        assert_eq!(routes["same"].channel, routes["22"].channel);
        assert!(!routes.contains_key("23"));
    }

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

    const NEON: &str = "e0c5d095ace37f33835c6105e2123a396363a162fb2b78d2f5b8e5601c2977bd";

    fn agy_prompt() -> String {
        format!("<USER_REQUEST>\n<context>\nScope: thread\nSession scope: thread\nChannel: buzz-agent-fleet (#2e80ec3c-adf3-4715-9113-a241d273a57e)\nThread root: {}\nAgent: {NEON}\n</context>\n\n<mention>\nx\n</mention>\n\n<buzz-event>\n{{}}\n</buzz-event>\n</USER_REQUEST>", "b".repeat(64))
    }

    // Row shapes copied from live ~/.gemini/antigravity-cli/brain transcripts.
    fn agy_rows(tool_status: &str) -> Vec<Value> {
        vec![
            json!({"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","created_at":"2026-12-03T02:51:44Z","content":agy_prompt()}),
            json!({"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-03T02:51:44Z","model":"gemini-4-neon-high","input_tokens":9597,"cache_read_tokens":0,"output_tokens":451,"thinking":"t",
                "tool_calls":[{"name":"run_command","args":{"CommandLine":"\"date -u\"","WaitMsBeforeAsync":"10000"}},
                              {"name":"call_mcp_tool","args":{"ServerName":"\"buzz\"","ToolName":"\"send\"","Arguments":"{\"text\":\"hi\"}"}}]}),
            json!({"step_index":2,"source":"MODEL","type":"GENERIC","status":tool_status,"created_at":"2026-12-03T02:51:50Z","content":"Command output: Thu Dec 3","error":"exit status 1"}),
            json!({"step_index":3,"source":"MODEL","type":"GENERIC","status":"DONE","created_at":"2026-12-03T02:51:51Z","content":"sent"}),
            json!({"step_index":4,"source":"SYSTEM","type":"ERROR_MESSAGE","status":"DONE","created_at":"2026-12-03T02:51:52Z","error":"model output error: 429 rate limit"}),
            json!({"step_index":5,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-03T02:52:03Z","model":"gemini-4-neon-high","input_tokens":5091,"cache_read_tokens":10178,"output_tokens":10,"content":"Posted the fleet report."}),
        ]
    }

    fn replay_agy(rows: &[Value], conv: &str) -> Vec<Envelope> {
        let prompt = agy_prompt();
        let route = agy_user_route(&prompt).unwrap();
        let mut st = TurnState::default();
        rows.iter()
            .flat_map(|r| {
                let p = (r["type"] == "USER_INPUT").then_some(prompt.as_str());
                parse_agy(r, conv, &route, p, &mut st)
            })
            .collect()
    }

    fn fixture_rows(text: &str) -> Vec<Value> {
        text.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn ended_run_accepts_blank_terminal_planner_when_no_results_are_pending() {
        let rows = fixture_rows(include_str!("../tests/fixtures/agy-8198d404-tail.jsonl"));
        let r = route();
        let mut st = TurnState::default();
        begin(&mut st, "8198d404:43", "2026-12-03T18:45:01Z");
        for row in &rows {
            parse_agy(row, "8198d404", &r, None, &mut st);
        }
        assert!(st.turn.is_some());
        assert!(st.agy_pending.is_empty());
        let end = agy_finish(
            "8198d404",
            &r,
            &mut st,
            "2026-12-03T18:46:00Z",
            "agy run ended without a final response",
        )
        .unwrap();
        assert_eq!(end.kind, "turn_completed");
        assert_eq!(end.payload["dash"]["result"], "ok");
        assert_eq!(end.payload["dash"]["tools"], 2);
    }

    #[test]
    fn ended_run_still_fails_with_pending_results_or_trailing_error() {
        let r = route();
        for row in [
            json!({"step_index":1,"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-03T18:45:01Z","tool_calls":[{"name":"mcp_buzz_read","args":{}}]}),
            json!({"step_index":1,"type":"ERROR_MESSAGE","status":"DONE","created_at":"2026-12-03T18:45:01Z","error":"bad output"}),
        ] {
            let mut st = TurnState::default();
            begin(&mut st, "failed:0", "2026-12-03T18:45:00Z");
            parse_agy(&row, "failed", &r, None, &mut st);
            let end = agy_finish(
                "failed",
                &r,
                &mut st,
                "2026-12-03T18:45:02Z",
                "agy run ended without a final response",
            )
            .unwrap();
            assert_eq!(end.kind, "turn_error");
            assert_eq!(end.payload["dash"]["result"], "fail");
        }
    }

    #[test]
    fn agy_routes_from_context_or_identity_and_rejects_cut_blocks() {
        let r = agy_user_route(&agy_prompt()).unwrap();
        assert_eq!(r.seat, NEON);
        assert_eq!(
            r.channel.as_deref(),
            Some("2e80ec3c-adf3-4715-9113-a241d273a57e")
        );
        assert_eq!(r.thread_root, Some("b".repeat(64)));
        // First prompt: Goose system prompt first, context cut by truncation.
        let first = format!("<USER_REQUEST>\nYou are goose\n\n<identity>\nYou are Neon (pubkey {NEON}).\n</identity>\n<context>\nScope: thread\nChannel: x (#2e80ec3c-adf3-");
        let r = agy_user_route(&first).unwrap();
        assert_eq!((r.seat.as_str(), r.channel), (NEON, None));
        assert!(agy_user_route("Use run_command to run `ls`").is_none());
        assert!(agy_user_route("<context>\nAgent: nothex\n</context>").is_none());
    }

    #[test]
    fn agy_turn_has_live_tools_real_work_posts_and_final_text() {
        let envs = replay_agy(&agy_rows("DONE"), "conv1");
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
        assert!(envs.iter().all(|e| e.turn_id.as_deref() == Some("conv1:0")));
        assert_eq!(envs[1].timestamp, "2026-12-03T02:51:44Z");
        assert_eq!(envs[2].payload["params"]["update"]["title"], "buzz__send");
        assert_eq!(envs[3].payload["params"]["update"]["status"], "completed");
        assert_eq!(envs[0].payload["threadRootEventId"], "b".repeat(64));
        let end = envs.last().unwrap();
        let d = &end.payload["dash"];
        assert_eq!(d["result"], "ok");
        assert_eq!(d["tools"], 2);
        assert_eq!(d["posts"], 1);
        assert_eq!(d["workMs"], 19_000);
        assert_eq!(d["model"], "gemini-4-neon-high");
        assert_eq!(d["medium"], "channel");
        assert_eq!(d["tokIn"], 9597 + 5091 + 10178);
        assert_eq!(d["retries"], 1);
        assert_eq!(d["rateLimited"], 1);
        assert!(end
            .summarize
            .as_ref()
            .unwrap()
            .input
            .contains("Posted the fleet report."));
    }

    #[test]
    fn agy_acp_mcp_buzz_send_tool_counts_as_a_post() {
        let mut rows = agy_rows("DONE");
        rows[1]["tool_calls"] = json!([{
            "name": "mcp_buzz_send",
            "args": {"text": "hi"}
        }]);
        rows.remove(3);

        let envs = replay_agy(&rows, "conv-post");
        let dash = &envs.last().unwrap().payload["dash"];
        assert_eq!(dash["tools"], 1);
        assert_eq!(dash["posts"], 1);
    }

    #[test]
    fn trailing_agy_error_does_not_open_a_second_turn() {
        let mut rows = agy_rows("DONE");
        rows.truncate(4);
        // Exact tail from Neon ACP Test conversation f2395123. Agy first emits
        // an invalid empty response, records the model error, then retries with
        // the final text. All three rows belong to the USER_INPUT at step 0.
        rows.extend([
            json!({"step_index":7,"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-03T15:14:05Z","model":"gemini-4-neon-high","input_tokens":2942,"output_tokens":18,"cache_read_tokens":41785,"tool_calls":null,"content":null}),
            json!({"step_index":8,"type":"ERROR_MESSAGE","status":"DONE","created_at":"2026-12-03T15:14:10Z","content":"Error: model output error: model output must contain either output text or tool calls, these cannot both be empty, please try again","error":"model output error: model output must contain either output text or tool calls, these cannot both be empty, please try again"}),
            json!({"step_index":9,"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-03T15:14:10Z","model":"gemini-4-neon-high","input_tokens":2106,"output_tokens":225,"cache_read_tokens":42678,"tool_calls":null,"content":"Sent reply (`4b6de87206bc65e70dbf3d83978b87db40ba96872cb6e5ed42d25c636b9a444c`)."}),
        ]);

        let envs = replay_agy(&rows, "conv-error-tail");
        let completed: Vec<_> = envs.iter().filter(|e| e.kind == "turn_completed").collect();
        assert_eq!(completed.len(), 1);
        assert_eq!(completed[0].turn_id.as_deref(), Some("conv-error-tail:0"));
        assert_eq!(completed[0].payload["dash"]["retries"], 1);
        assert_eq!(completed[0].payload["dash"]["tools"], 2);

        let route = agy_user_route(&agy_prompt()).unwrap();
        let mut fresh = TurnState::default();
        let orphan = parse_agy(
            rows.last().unwrap(),
            "conv-error-tail",
            &route,
            None,
            &mut fresh,
        );
        assert!(orphan.is_empty());
        assert!(fresh.turn.is_none());
    }

    #[test]
    fn agy_failed_tool_and_abandoned_run_report_failure() {
        let envs = replay_agy(&agy_rows("ERROR"), "conv2");
        assert_eq!(envs[3].payload["params"]["update"]["status"], "failed");
        // Run dies after the tools; the next prompt closes it as failed.
        let mut rows = agy_rows("DONE");
        rows.truncate(4);
        let mut next = rows[0].clone();
        next["step_index"] = json!(9);
        next["created_at"] = json!("2026-12-03T03:00:00Z");
        rows.push(next);
        let envs = replay_agy(&rows, "conv3");
        let ends: Vec<_> = envs.iter().filter(|e| e.kind == "turn_error").collect();
        assert_eq!(ends.len(), 1);
        assert_eq!(ends[0].turn_id.as_deref(), Some("conv3:0"));
        assert_eq!(ends[0].payload["dash"]["result"], "fail");
        assert_eq!(envs.last().unwrap().kind, "turn_started");
        assert_eq!(envs.last().unwrap().turn_id.as_deref(), Some("conv3:9"));
    }

    #[test]
    fn concurrent_agy_conversations_stay_separate() {
        let rows = agy_rows("DONE");
        let route = agy_user_route(&agy_prompt()).unwrap();
        let (mut a, mut b) = (TurnState::default(), TurnState::default());
        let mut envs = Vec::new();
        for r in &rows {
            envs.extend(parse_agy(r, "convA", &route, None, &mut a));
            envs.extend(parse_agy(r, "convB", &route, None, &mut b));
        }
        for conv in ["convA", "convB"] {
            let mine: Vec<_> = envs
                .iter()
                .filter(|e| e.session_id.as_deref() == Some(conv))
                .collect();
            assert_eq!(mine.first().unwrap().kind, "turn_started");
            assert_eq!(mine.last().unwrap().kind, "turn_completed");
            assert_eq!(mine.last().unwrap().payload["dash"]["tools"], 2);
            assert!(mine
                .iter()
                .all(|e| e.turn_id.as_deref() == Some(&format!("{conv}:0"))));
        }
    }

    #[test]
    fn no_secret_reaches_the_frame_from_an_agy_transcript() {
        let bearer = "Bearer SUPERSECRETBUZZTOKEN0123456789";
        let gemini = r#"{"access_token":"ya29.a0AfB_byCsecretAccessToken1234567890","refresh_token":"1//0gSecretRefreshToken1234567890abc","client_secret":"GOCSPX-secretclient"}"#;
        let mut rows = agy_rows("DONE");
        rows[1]["tool_calls"][0]["args"]["CommandLine"] =
            json!(format!("\"curl -H 'Authorization: {bearer}' http://127.0.0.1/mcp; cat ~/.gemini/oauth_creds.json\""));
        rows[1]["tool_calls"][1]["args"]["Arguments"] = json!(format!(
            "{{\"headers\":{{\"Authorization\":\"{bearer}\"}}}}"
        ));
        rows[2]["content"] = json!(gemini);
        rows[5]["content"] = json!(format!("token {bearer} {gemini}"));
        let envs = replay_agy(&rows, "conv-s");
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
}
