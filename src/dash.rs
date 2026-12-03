//! Dashboard fields on a turn's end: medium, result, error class, usage counts,
//! and an optional short summary written once per turn by an opt-in
//! OpenAI-compatible chat-completions endpoint.
//!
//! The summary model never sees raw error text, and `payload.dash` never carries
//! raw error text.

use crate::frame::{scrub, scrub_text};
use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Longest summary input sent to the model.
pub const SUMMARY_INPUT: usize = 2048;
/// Words kept from a summary.
pub const SUMMARY_WORDS: usize = 7;
/// Consecutive failures before the circuit breaker opens.
pub const BREAKER_AFTER: u32 = 5;
pub const BREAKER_FOR: Duration = Duration::from_secs(300);
/// Per-call HTTP timeout for summary generation.
pub const SUMMARY_TIMEOUT: Duration = Duration::from_secs(8);
/// Retention window for cached summary attempts.
pub const CACHE_DAYS: i64 = 14;
/// Maximum queued summary jobs in memory.
pub const MAX_SUMMARY_QUEUE: usize = 256;

/// Default Linux Secret Service lookup coordinates for an optional summarizer key.
pub const KEY_SERVICE: &str = "buzz-seat-telemetry";
pub const KEY_ACCOUNT: &str = "summarizer";

/// Configuration for the optional turn-end summarizer.
///
/// Disabled by default unless both `BUZZ_TELEMETRY_SUMMARY_URL` and a key are
/// provided. Plain HTTP is allowed only for loopback hosts (`127.0.0.1`,
/// `localhost`, `[::1]`) so bearer tokens never travel unencrypted on a network.
#[derive(Clone)]
pub struct SummaryConfig {
    pub endpoint: String,
    pub model: String,
    pub key: Zeroizing<String>,
}

impl SummaryConfig {
    pub fn validate_endpoint(url: &str) -> Result<()> {
        let parsed = reqwest::Url::parse(url).map_err(|e| anyhow!("invalid summary URL: {e}"))?;
        match parsed.scheme() {
            "https" => Ok(()),
            "http" => {
                let is_loopback = matches!(
                    parsed.host_str(),
                    Some("localhost") | Some("127.0.0.1") | Some("::1") | Some("[::1]")
                );
                if is_loopback {
                    Ok(())
                } else {
                    bail!("refusing plain http summary URL for non-loopback host; use https")
                }
            }
            other => bail!("unsupported summary URL scheme: {other}"),
        }
    }

    pub async fn from_env() -> Option<Self> {
        let endpoint = std::env::var("BUZZ_TELEMETRY_SUMMARY_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        if let Err(e) = Self::validate_endpoint(&endpoint) {
            tracing::warn!("ignoring BUZZ_TELEMETRY_SUMMARY_URL: {e}");
            return None;
        }
        let model = std::env::var("BUZZ_TELEMETRY_SUMMARY_MODEL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "local-fast".to_string());
        let key = crate::keys::load_summarizer_key().await?;
        Some(Self {
            endpoint,
            model,
            key,
        })
    }
}

/// Builds an HTTP client for summary requests: disables redirects so bearer
/// tokens are never forwarded to redirect targets, and enforces a connect timeout.
pub fn build_http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(SUMMARY_TIMEOUT)
        .build()
        .map_err(|e| anyhow!("build http client: {e}"))
}

/// Writes `bytes` atomically to `path` with mode `0600` (and parent dir `0700`)
/// on Unix, syncing to disk before rename.
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// A turn end waiting for its summary: scrubbed model input and, for a failed
/// turn, the error text the summary must not echo.
#[derive(Debug, Clone, PartialEq)]
pub struct Pending {
    pub input: String,
    pub error: Option<String>,
}

/// Facts gathered from transcript records while a turn runs.
#[derive(Debug, Clone, Default)]
pub struct TurnFacts {
    pub medium: Option<&'static str>,
    pub channel_name: Option<String>,
    pub started_ms: Option<i64>,
    pub tools: u32,
    pub last_tool: Option<String>,
    pub last_tool_failed: bool,
    pub last_text: Option<String>,
    pub model: Option<String>,
    pub tokens: Option<Tokens>,
    pub usage_ids: HashSet<String>,
    pub posts: u32,
    pub retries: u32,
    pub rate_limited: u32,
}

/// Prompt tokens include cached tokens (`cache_read` and `cache_write`).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Tokens {
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
}

impl TurnFacts {
    /// First prompt carrying a Buzz `<context>` classifies the turn's medium.
    pub fn see_prompt(&mut self, text: &str) {
        if self.medium.is_some() {
            return;
        }
        if let Some((m, name)) = classify(text) {
            self.medium = Some(m);
            self.channel_name = name;
        }
    }

    pub fn see_text(&mut self, text: &str) {
        let t = text.trim();
        if !t.is_empty() {
            self.last_text = Some(t.to_string());
        }
    }

    pub fn see_usage(&mut self, t: Tokens) {
        let sum = self.tokens.get_or_insert_with(Tokens::default);
        sum.input = sum.input.saturating_add(t.input);
        sum.output = sum.output.saturating_add(t.output);
        sum.cache_read = sum.cache_read.saturating_add(t.cache_read);
        sum.cache_write = sum.cache_write.saturating_add(t.cache_write);
    }

    pub fn see_model(&mut self, model: &str) {
        let m = scrub(model.trim());
        if !m.is_empty() && m.len() <= 60 && !m.starts_with('<') {
            self.model = Some(m);
        }
    }

    pub fn see_retry(&mut self, error: &str) {
        self.retries = self.retries.saturating_add(1);
        let e = error.to_ascii_lowercase();
        if e.contains("429") || e.contains("rate_limit") || e.contains("rate limit") {
            self.rate_limited = self.rate_limited.saturating_add(1);
        }
    }

    pub fn see_tool(&mut self, name: &str) {
        if is_send(name) {
            self.posts = self.posts.saturating_add(1);
        }
        self.tools = self.tools.saturating_add(1);
        self.last_tool = Some(name.to_string());
        self.last_tool_failed = false;
    }
}

/// Recognizes Buzz's message-posting tools (`send` and `reply_in_subthread`)
/// across Claude, Goose, and Codex harnesses.
pub fn is_send(name: &str) -> bool {
    matches!(
        name,
        "send"
            | "mcp_buzz_send"
            | "mcp__buzz__send"
            | "buzz__send"
            | "reply_in_subthread"
            | "mcp__buzz__reply_in_subthread"
            | "buzz__reply_in_subthread"
    )
}

fn section<'a>(text: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>\n");
    let close = format!("\n</{tag}>");
    let start = if text.starts_with(&open) {
        open.len()
    } else {
        text.find(&format!("\n{open}"))? + open.len() + 1
    };
    let end = text[start..].find(&close)? + start;
    Some(&text[start..end])
}

fn has_section(text: &str, tag: &str) -> bool {
    section(text, tag).is_some()
}

/// Classifies a turn's medium (`dm`, `channel`, `job`, `solo`) from its top-level
/// `<context>` and section markers without reading quoted history.
pub fn classify(text: &str) -> Option<(&'static str, Option<String>)> {
    let ctx = section(text, "context")?;
    let woken = has_section(text, "interest");
    let human = has_section(text, "buzz-event")
        || has_section(text, "mention")
        || has_section(text, "self-handoff")
        || has_section(text, "new-message-arrived-while-you-were-working");
    if woken || !human {
        return Some(("job", None));
    }
    if let Ok(v) = serde_json::from_str::<Value>(ctx.trim()) {
        let name = v["channel_name"].as_str().map(str::to_string);
        if matches!(v["session_scope"].as_str(), Some("dm"))
            || name
                .as_deref()
                .is_some_and(|n| n == "DM" || n.starts_with("Group DM"))
        {
            return Some(("dm", None));
        }
        if v["posting"].as_str() == Some("top-level") {
            return Some(("solo", name));
        }
        return Some(("channel", name));
    }
    let line = |key: &str| {
        ctx.lines()
            .find_map(|l| l.strip_prefix(key).map(|v| v.trim().to_string()))
    };
    if line("Scope:").as_deref() == Some("dm") {
        return Some(("dm", None));
    }
    let name = line("Channel:").and_then(|c| {
        let n = c
            .rsplit_once(" (#")
            .map_or(c.as_str(), |(n, _)| n)
            .trim()
            .to_string();
        (!n.is_empty()).then_some(n)
    });
    if ctx.contains("This is a continuous personal chat") {
        return Some(("solo", name));
    }
    Some(("channel", name))
}

/// Coarse error label for a failed turn. Never returns raw error text.
pub fn error_class(text: &str) -> &'static str {
    let t = text.to_ascii_lowercase();
    if t.contains("429")
        || t.contains("rate limit")
        || t.contains("rate_limit")
        || t.contains("cooldown")
    {
        "gateway_429"
    } else if t.contains("loop guard")
        || t.contains("loop_guard")
        || t.contains("repetition loop")
        || t.contains("repeating the same")
    {
        "loop_guard"
    } else if t.contains("maximum number of actions") {
        "turn_limit"
    } else if t.contains("authentication") || t.contains("unauthorized") || t.contains("401") {
        "gateway_auth"
    } else if t.contains("exited")
        || t.contains("exit code")
        || t.contains("panic")
        || t.contains("terminated")
        || t.contains("killed")
    {
        "harness_exit"
    } else if t.contains("api error")
        || t.contains("overloaded")
        || t.contains("502")
        || t.contains("503")
        || t.contains("504")
        || t.contains("500")
        || t.contains("timeout")
        || t.contains("timed out")
        || t.contains("gateway")
        || t.contains("connection")
        || t.contains("server error")
        || t.contains("bad request")
        || t.contains("invalid model")
    {
        "gateway_other"
    } else {
        "other"
    }
}

/// Device label for `dash.host`: `BUZZ_SEAT_HOST`, else `/etc/hostname`, else
/// `/proc/sys/kernel/hostname`. Returns `None` if no usable name exists.
pub fn host() -> Option<&'static str> {
    static H: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    H.get_or_init(|| {
        let env = std::env::var("BUZZ_SEAT_HOST").ok();
        let file = |p: &str| std::fs::read_to_string(p).ok();
        host_from(&[
            env,
            file("/etc/hostname"),
            file("/proc/sys/kernel/hostname"),
        ])
    })
    .as_deref()
}

pub fn host_from(candidates: &[Option<String>]) -> Option<String> {
    candidates
        .iter()
        .flatten()
        .map(|h| scrub(h.trim()))
        .find(|h| !h.is_empty() && h.len() <= 40 && !h.contains("[redacted]"))
}

/// Builds the `payload.dash` (v1) object for a turn end.
pub fn dash(facts: &TurnFacts, ended_ms: i64, error: Option<&str>, summary: &str) -> Value {
    let (result, class) = match error {
        Some(e) => ("fail", Some(error_class(e))),
        None => ("ok", None),
    };
    let mut d = json!({
        "v": 1,
        "medium": facts.medium.unwrap_or("channel"),
        "result": result,
        "summary": summary,
        "tools": facts.tools,
    });
    if let Some(n) = &facts.channel_name {
        if facts.medium != Some("dm") && facts.medium != Some("job") {
            d["channelName"] = Value::String(scrub(n));
        }
    }
    if let Some(c) = class {
        d["errorClass"] = Value::String(c.into());
    }
    if let Some(h) = host() {
        d["host"] = Value::String(h.into());
    }
    if let Some(s) = facts.started_ms {
        d["workMs"] = json!((ended_ms - s).max(0));
    }
    if let Some(m) = &facts.model {
        d["model"] = Value::String(m.clone());
    }
    if let Some(t) = facts.tokens {
        d["tokIn"] = json!(t.input);
        d["tokOut"] = json!(t.output);
        d["tokCacheRead"] = json!(t.cache_read);
        d["tokCacheWrite"] = json!(t.cache_write);
    }
    d["posts"] = json!(facts.posts);
    d["retries"] = json!(facts.retries);
    d["rateLimited"] = json!(facts.rate_limited);
    d
}

/// Scrubs the turn's last message and tool name into a bounded summarizer prompt.
/// Error text is never included.
pub fn summary_input(facts: &TurnFacts) -> Option<String> {
    let text = facts
        .last_text
        .as_deref()
        .map(scrub_long)
        .unwrap_or_default();
    let tool = facts.last_tool.as_deref().map(scrub).unwrap_or_default();
    if text.is_empty() && tool.is_empty() {
        return None;
    }
    let mut s = format!(
        "Last tool: {}\nLast message: {}",
        if tool.is_empty() { "none" } else { &tool },
        text
    );
    if s.len() > SUMMARY_INPUT {
        let mut end = SUMMARY_INPUT;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    Some(s)
}

/// Scrubs the entire message once (avoiding chunk-boundary splits), then keeps
/// the tail end where conclusions appear.
fn scrub_long(text: &str) -> String {
    let scrubbed = scrub_text(text);
    let keep = SUMMARY_INPUT - 64;
    if scrubbed.len() > keep {
        let mut start = scrubbed.len() - keep;
        while !scrubbed.is_char_boundary(start) {
            start += 1;
        }
        scrubbed[start..].to_string()
    } else {
        scrubbed
    }
}

/// Trims a model summary to seven plain words; returns empty if it contains
/// redacted material or echoes the error text.
pub fn clean_summary(reply: &str, error: Option<&str>) -> String {
    let words: Vec<&str> = reply
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .split_whitespace()
        .map(|w| w.trim_matches(|c: char| c == '"' || c == '\'' || c == '*' || c == '`'))
        .filter(|w| !w.is_empty())
        .take(SUMMARY_WORDS)
        .collect();
    let mut s = words.join(" ");
    s = s.trim_end_matches(['.', '!', ':', ';', ',']).to_string();
    let s = scrub(&s);
    if s.contains("[redacted]") {
        return String::new();
    }
    if let Some(e) = error {
        let e = e.to_ascii_lowercase();
        let w: Vec<String> = s.split_whitespace().map(str::to_ascii_lowercase).collect();
        if w.windows(3).any(|t| e.contains(&t.join(" "))) {
            return String::new();
        }
    }
    s
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "s", content = "x")]
pub enum Attempt {
    #[serde(rename = "p")]
    Pending,
    #[serde(rename = "b")]
    Blank,
    #[serde(rename = "t")]
    Text(String),
}

pub struct Cache {
    path: PathBuf,
    map: HashMap<String, (i64, Attempt)>,
}

impl Cache {
    pub fn load(path: &Path) -> Self {
        let map = std::fs::read_to_string(path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        Self {
            path: path.into(),
            map,
        }
    }

    pub fn get(&self, key: &str) -> Option<&Attempt> {
        self.map.get(key).map(|(_, a)| a)
    }

    pub fn put(&mut self, key: String, attempt: Attempt, now: i64) -> bool {
        self.map.insert(key, (now, attempt));
        let cutoff = now - CACHE_DAYS * 86_400;
        self.map.retain(|_, (t, _)| *t >= cutoff);
        let ok = serde_json::to_vec(&self.map)
            .ok()
            .and_then(|b| write_private_atomic(&self.path, &b).ok())
            .is_some();
        if !ok {
            tracing::debug!("summary cache not saved");
        }
        ok
    }
}

#[derive(Default)]
pub struct Breaker {
    fails: u32,
    open_until: Option<Instant>,
}

impl Breaker {
    pub fn allow(&mut self, now: Instant) -> bool {
        match self.open_until {
            Some(t) if now < t => false,
            Some(_) => {
                self.open_until = None;
                self.fails = 0;
                true
            }
            None => true,
        }
    }

    pub fn record(&mut self, ok: bool, now: Instant) {
        if ok {
            self.fails = 0;
            return;
        }
        self.fails += 1;
        if self.fails >= BREAKER_AFTER && self.open_until.is_none() {
            self.open_until = Some(now + BREAKER_FOR);
            tracing::warn!(
                "summarizer failed {BREAKER_AFTER} times in a row; summaries off for 5 min"
            );
        }
    }
}

#[derive(Debug, Clone)]
pub struct Job<E> {
    pub key: String,
    pub seat: String,
    pub end: E,
    pub pending: Pending,
}

#[derive(Debug, PartialEq)]
pub enum Submitted {
    Done(String),
    Attempted,
    Queued,
    Off,
}

/// Serialized one-attempt-per-turn summarizer queue with bounded backlog and
/// persisted attempt markers across restarts.
pub struct Summarizer<E> {
    pub cache: Cache,
    breaker: Breaker,
    queue: VecDeque<Job<E>>,
    in_flight: bool,
    enabled: bool,
}

impl<E> Summarizer<E> {
    pub fn new(cache: Cache, enabled: bool) -> Self {
        Self {
            cache,
            breaker: Breaker::default(),
            queue: VecDeque::new(),
            in_flight: false,
            enabled,
        }
    }

    pub fn enable(&mut self, on: bool) {
        self.enabled = on;
    }

    pub fn submit(
        &mut self,
        seat: &str,
        turn: &str,
        end: E,
        pending: Pending,
        now: i64,
    ) -> Submitted {
        let key = format!("{seat}:{turn}");
        match self.cache.get(&key) {
            Some(Attempt::Text(t)) => return Submitted::Done(t.clone()),
            Some(_) => return Submitted::Attempted,
            None => {}
        }
        if !self.enabled {
            return Submitted::Off;
        }
        if self.queue.len() >= MAX_SUMMARY_QUEUE {
            let _ = self.cache.put(key, Attempt::Blank, now);
            return Submitted::Attempted;
        }
        if !self.cache.put(key.clone(), Attempt::Pending, now) {
            return Submitted::Off;
        }
        self.queue.push_back(Job {
            key,
            seat: seat.to_string(),
            end,
            pending,
        });
        Submitted::Queued
    }

    pub fn next(&mut self, at: Instant, now: i64) -> Option<Job<E>> {
        if self.in_flight {
            return None;
        }
        while let Some(job) = self.queue.pop_front() {
            if self.breaker.allow(at) {
                self.in_flight = true;
                return Some(job);
            }
            self.cache.put(job.key, Attempt::Blank, now);
        }
        None
    }

    pub fn finish(
        &mut self,
        key: &str,
        reply: Result<String>,
        at: Instant,
        now: i64,
    ) -> Option<String> {
        self.in_flight = false;
        self.breaker.record(reply.is_ok(), at);
        let text = reply.unwrap_or_default();
        let attempt = if text.is_empty() {
            Attempt::Blank
        } else {
            Attempt::Text(text.clone())
        };
        self.cache.put(key.to_string(), attempt, now);
        (!text.is_empty()).then_some(text)
    }
}

const PROMPT: &str = "You label an AI agent's finished turn for a dashboard. Reply with what the agent did or concluded, at most 7 words, past tense, no punctuation, no quotes. Output only the label.";

/// Makes one bounded call to the configured OpenAI-compatible chat endpoint.
pub async fn summarize(
    client: &reqwest::Client,
    cfg: &SummaryConfig,
    input: &str,
) -> Result<String> {
    let body = json!({
        "model": cfg.model,
        "max_tokens": 24,
        "temperature": 0,
        "messages": [
            {"role": "system", "content": PROMPT},
            {"role": "user", "content": input},
        ],
    });
    let resp = client
        .post(&cfg.endpoint)
        .bearer_auth(&*cfg.key)
        .json(&body)
        .timeout(SUMMARY_TIMEOUT)
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(anyhow!("summarizer status {}", resp.status().as_u16()));
    }
    let v: Value = resp.json().await?;
    v["choices"][0]["message"]["content"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| anyhow!("summarizer reply had no content"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claude(ctx: &str, sections: &str) -> String {
        format!("<thread-context>\n{{\"messages\":[{{\"content\":\"Scope: dm\\n<interest>\"}}]}}\n</thread-context>\n<context>\n{ctx}\n</context>\n{sections}")
    }

    #[test]
    fn medium_from_claude_prompt() {
        let ch = claude(
            "Scope: thread\nSession scope: thread\nChannel: engineering (#11111111-1111-4111-8111-111111111111)\nThread root: x",
            "<mention>\nm\n</mention>\n<buzz-event>\n{}\n</buzz-event>",
        );
        assert_eq!(classify(&ch), Some(("channel", Some("engineering".into()))));
        let dm = claude(
            "Scope: dm\nSession scope: dm conversation\nChannel: DM (#22222222-2222-4222-8222-222222222222)",
            "<mention>\nm\n</mention>\n<buzz-event>\n{}\n</buzz-event>",
        );
        assert_eq!(classify(&dm), Some(("dm", None)));
        let solo = claude(
            "Scope: channel\nSession scope: channel\nChannel: scratchpad (#33333333-3333-4333-8333-333333333333)\nIMPORTANT: This is a continuous personal chat in the current channel.",
            "<buzz-event>\n{}\n</buzz-event>",
        );
        assert_eq!(classify(&solo), Some(("solo", Some("scratchpad".into()))));
        let job = claude(
            "Scope: thread\nChannel: engineering (#11111111-1111-4111-8111-111111111111)",
            "<interest>\nwatch CI\n</interest>",
        );
        assert_eq!(classify(&job), Some(("job", None)));
        let timer = claude(
            "Scope: thread\nChannel: ops (#11111111-1111-4111-8111-111111111111)",
            "",
        );
        assert_eq!(classify(&timer), Some(("job", None)));
    }

    #[test]
    fn medium_from_codex_prompt() {
        let wrap = |ctx: &str| {
            format!("<thread-context>\n{{}}\n</thread-context>\n<context>\n{ctx}\n</context>\n<mention>\nm\n</mention>")
        };
        assert_eq!(
            classify(&wrap(
                r#"{"agent":"a","channel_id":"11111111-1111-4111-8111-111111111111","channel_name":"engineering","session_scope":"thread"}"#
            )),
            Some(("channel", Some("engineering".into())))
        );
        assert_eq!(
            classify(&wrap(
                r#"{"agent":"a","channel_id":"22222222-2222-4222-8222-222222222222","channel_name":"DM","session_scope":"channel"}"#
            )),
            Some(("dm", None))
        );
        assert_eq!(
            classify(&wrap(
                r#"{"agent":"a","channel_name":"scratchpad","session_scope":"channel","posting":"top-level"}"#
            )),
            Some(("solo", Some("scratchpad".into())))
        );
    }

    #[test]
    fn medium_from_goose_prompt() {
        let prompt = "<context>\nScope: channel\nSession scope: channel\nChannel: docs-review (#44444444-4444-4444-8444-444444444444)\nAgent: x\n</context>\n<mention>\nm\n</mention>";
        assert_eq!(
            classify(prompt),
            Some(("channel", Some("docs-review".into())))
        );
        let tc = "<turn-context>\n<current-time>2026-12-01 12:00:00 +00:00</current-time>\n</turn-context>";
        assert_eq!(classify(tc), None);
    }

    #[test]
    fn unclassifiable_stays_channel_with_no_name() {
        let f = TurnFacts::default();
        let d = dash(&f, 0, None, "");
        assert_eq!(d["medium"], "channel");
        assert!(d.get("channelName").is_none());
        assert_eq!(d["host"].as_str(), host());
        let s = |v: &str| Some(v.to_string());
        assert_eq!(host_from(&[None, s("host-a\n"), s("other")]), s("host-a"));
        assert_eq!(host_from(&[s("  "), s("host-b")]), s("host-b"));
        assert_eq!(host_from(&[s("override"), s("host-a")]), s("override"));
        assert_eq!(host_from(&[s(&"x".repeat(41)), None]), None);
        assert_eq!(host_from(&[None, None]), None);
    }

    #[test]
    fn error_classes_are_labels() {
        assert_eq!(
            error_class("API Error: 429 cooldown for model-a"),
            "gateway_429"
        );
        assert_eq!(
            error_class("loop guard tripped after 40 identical calls"),
            "loop_guard"
        );
        assert_eq!(
            error_class("harness exited with exit code 1"),
            "harness_exit"
        );
        assert_eq!(error_class("API Error: 503 upstream"), "gateway_other");
        assert_eq!(error_class("something odd"), "other");
        assert_eq!(
            error_class("Server error: The model is repeating the same chunk"),
            "loop_guard"
        );
        assert_eq!(
            error_class("Authentication error: Status: 401 Unauthorized"),
            "gateway_auth"
        );
        assert_eq!(
            error_class("I've reached the maximum number of actions I can do without user input."),
            "turn_limit"
        );
        let f = TurnFacts::default();
        let d = dash(
            &f,
            0,
            Some("API Error: 429 token sk-abcdef123456 cooldown"),
            "",
        );
        assert_eq!(d["result"], "fail");
        assert_eq!(d["errorClass"], "gateway_429");
        let s = d.to_string();
        assert!(!s.contains("sk-abc") && !s.contains("API Error"));
    }

    #[test]
    fn summary_never_carries_raw_error_or_secrets_even_across_1kb_boundary() {
        let err = "API Error: 429 rate limit exceeded for key";
        assert_eq!(
            clean_summary("Rate limit exceeded for key again", Some(err)),
            ""
        );
        assert_eq!(
            clean_summary("\"Deployed reviewed build and saved cursors.\"", Some(err)),
            "Deployed reviewed build and saved cursors"
        );
        assert_eq!(
            clean_summary("one two three four five six seven eight nine", None),
            "one two three four five six seven"
        );
        assert_eq!(clean_summary("leaked sk-abcdefghijkl", None), "");
        let mut f = TurnFacts::default();
        // No whitespace before byte 1024; secret spans byte 1024.
        f.see_text(&format!("{}:sk-boundarySecretValue9999", "a".repeat(1020)));
        f.see_tool("Bash");
        let inp = summary_input(&f).unwrap();
        assert!(inp.len() <= SUMMARY_INPUT);
        assert!(!inp.contains("boundarySecretValue9999"));
        assert!(summary_input(&TurnFacts::default()).is_none());
    }

    #[test]
    fn breaker_opens_after_five_failures_for_five_minutes() {
        let mut b = Breaker::default();
        let t0 = Instant::now();
        for _ in 0..5 {
            assert!(b.allow(t0));
            b.record(false, t0);
        }
        assert!(!b.allow(t0 + Duration::from_secs(299)));
        assert!(b.allow(t0 + Duration::from_secs(301)));
        b.record(true, t0);
        assert!(b.allow(t0));
    }

    #[test]
    fn summarizer_enforces_queue_cap_and_restart_idempotence() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("summaries.json");
        let mut s: Summarizer<()> = Summarizer::new(Cache::load(&p), true);
        let pending = || Pending {
            input: "Last tool: none\nLast message: hi".into(),
            error: None,
        };
        let t0 = Instant::now();
        assert_eq!(s.submit("s", "t1", (), pending(), 100), Submitted::Queued);
        let j = s.next(t0, 100).unwrap();
        assert_eq!(s.finish(&j.key, Err(anyhow!("timeout")), t0, 100), None);
        drop(s);

        let mut s2: Summarizer<()> = Summarizer::new(Cache::load(&p), true);
        assert_eq!(
            s2.submit("s", "t1", (), pending(), 200),
            Submitted::Attempted
        );
        for i in 0..MAX_SUMMARY_QUEUE {
            assert_eq!(
                s2.submit("s", &format!("q{i}"), (), pending(), 200),
                Submitted::Queued
            );
        }
        // Beyond MAX_SUMMARY_QUEUE settles blank without unbounded growth.
        assert_eq!(
            s2.submit("s", "overflow", (), pending(), 200),
            Submitted::Attempted
        );
    }
}
