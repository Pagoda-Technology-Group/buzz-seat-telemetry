//! Observer envelopes matching headless `buzz-acp` (block/buzz
//! `crates/buzz-acp/src/observer.rs`), secret scrubbing, size budgeting, and
//! NIP-44 encrypted kind-24200 frame construction.

use anyhow::{anyhow, Result};
use nostr::{Event, EventBuilder, Keys, PublicKey, Timestamp};
use regex::Regex;
use serde::Serialize;
use serde_json::{json, Value};
use std::sync::OnceLock;

/// Maximum UTF-8 byte length kept for a tool's scrubbed input or output field.
pub const MAX_FIELD: usize = 1024;

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Envelope {
    pub seq: u64,
    pub timestamp: String,
    pub kind: String,
    pub agent_index: Option<usize>,
    pub channel_id: Option<String>,
    pub session_id: Option<String>,
    pub turn_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    pub payload: Value,
    /// A turn end whose summary is still to be written; never serialized.
    #[serde(skip)]
    pub summarize: Option<crate::dash::Pending>,
}

struct SecretRule {
    re: Regex,
    replacement: &'static str,
}

fn secret_rules() -> &'static [SecretRule] {
    static RULES: OnceLock<Vec<SecretRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let specs: &[(&str, &str)] = &[
            // PEM private key blocks (complete or truncated).
            (
                r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                "[redacted]",
            ),
            (r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[^\r\n]*", "[redacted]"),
            // Embedded URL credentials (scheme://user:pass@host).
            (
                r"(?i)\b((?:https?|wss?|postgres(?:ql)?|mysql|redis|rediss|amqp|amqps|mongodb(?:\+srv)?)://)[^/\s:@]+:[^/\s@]+@",
                "${1}[redacted]@",
            ),
            // Nostr keys, hex digests / secrets.
            (r"\b[0-9a-fA-F]{64}\b", "[redacted]"),
            (r"nsec1[02-9ac-hj-np-z]{20,}", "[redacted]"),
            // Provider API keys & tokens.
            (r"\bsk-[A-Za-z0-9_\-]{8,}", "[redacted]"),
            (r"\b[srp]k_(?:live|test)_[A-Za-z0-9]{16,}", "[redacted]"),
            (r"\bwhsec_[A-Za-z0-9]{16,}", "[redacted]"),
            (r"\bgh[pousr]_[A-Za-z0-9]{20,}", "[redacted]"),
            (r"\bgithub_pat_[A-Za-z0-9_]{20,}", "[redacted]"),
            (r"\bglpat-[A-Za-z0-9_\-]{20,}", "[redacted]"),
            (r"\bxox[abprs]-[A-Za-z0-9\-]{10,}", "[redacted]"),
            (r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "[redacted]"),
            (r"\bAIza[0-9A-Za-z_\-]{35}\b", "[redacted]"),
            (r"\bcfut_[A-Za-z0-9_\-]{20,}", "[redacted]"),
            (r"\bxai-[A-Za-z0-9_\-]{20,}", "[redacted]"),
            (r"\bhf_[A-Za-z0-9]{20,}", "[redacted]"),
            (r"\bnpm_[A-Za-z0-9]{20,}", "[redacted]"),
            (r"\bpypi-[A-Za-z0-9_\-]{20,}", "[redacted]"),
            (r"\blin_api_[A-Za-z0-9]{20,}", "[redacted]"),
            (r"\bdp\.(?:st|pt|sa|ct)\.[A-Za-z0-9._\-]{20,}", "[redacted]"),
            (r"\b0\.[0-9a-fA-F\-]{36}\.[A-Za-z0-9+/=]{20,}", "[redacted]"),
            (r"\b[A-Za-z0-9+/]{86}==", "[redacted]"),
            // Google OAuth access and refresh tokens (Gemini / Antigravity CLI).
            (r"\bya29\.[A-Za-z0-9_\-]{20,}", "[redacted]"),
            (r"\b1//[A-Za-z0-9_\-]{20,}", "[redacted]"),
            (
                r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
                "[redacted]",
            ),
            // HTTP Authorization schemes.
            (r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._\-+/=]{8,}", "[redacted]"),
            // Key/value pairs in shell env, headers, YAML, and JSON (quoted or unquoted keys & values).
            (
                r#"(?i)(["']?\b(?:bw_session|session_?token|access_?token|refresh_?token|auth_?token|id_?token|token|secret|client_?secret|password|passwd|pwd|api[_-]?key|private[_-]?key|authorization)\b["']?\s*[=:]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;}\]]+)"#,
                "${1}[redacted]",
            ),
        ];
        specs
            .iter()
            .map(|(pat, replacement)| SecretRule {
                re: Regex::new(pat).expect("static secret pattern"),
                replacement,
            })
            .collect()
    })
}

/// Replaces all secret-shaped patterns in `text` without truncating.
pub fn scrub_text(text: &str) -> String {
    let mut out = text.to_string();
    for rule in secret_rules() {
        out = rule.re.replace_all(&out, rule.replacement).into_owned();
    }
    out
}

/// Redacts secret-shaped patterns first, then truncates to [`MAX_FIELD`] bytes
/// on a UTF-8 char boundary.
pub fn scrub(text: &str) -> String {
    let mut out = scrub_text(text);
    if out.len() > MAX_FIELD {
        let mut end = MAX_FIELD;
        while !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
        out.push('…');
    }
    out
}

/// Scrubs a JSON value as text and bounds it to [`MAX_FIELD`] bytes.
pub fn scrub_value(v: &Value) -> Value {
    let text = match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    Value::String(scrub(&text))
}

/// Maps tool names to ACP kinds so Agent Stats / Fleet counts shell commands.
pub fn acp_tool_kind(tool: &str) -> &'static str {
    match tool {
        "Bash" | "shell" | "exec_command" | "exec" | "developer__shell" | "local_shell" => {
            "execute"
        }
        "Read" | "read_file" | "view" => "read",
        "Edit" | "Write" | "apply_patch" | "edit_file" | "write_file" => "edit",
        "Grep" | "Glob" | "search" => "search",
        _ => "other",
    }
}

/// Builds an ACP `session/update` notification for a tool call or update.
pub fn tool_update(
    session_id: &str,
    tool_call_id: &str,
    title: Option<&str>,
    status: &str,
    raw_input: Option<&Value>,
    raw_output: Option<&Value>,
) -> Value {
    let mut update = json!({
        "sessionUpdate": if raw_input.is_some() { "tool_call" } else { "tool_call_update" },
        "toolCallId": tool_call_id,
        "status": status,
    });
    if let Some(t) = title {
        update["title"] = Value::String(scrub(t));
        update["kind"] = Value::String(acp_tool_kind(t).into());
    }
    if let Some(i) = raw_input {
        update["rawInput"] = scrub_value(i);
    }
    if let Some(o) = raw_output {
        update["rawOutput"] = scrub_value(o);
    }
    json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": { "sessionId": session_id, "update": update }
    })
}

/// Seals one envelope directly, or multiple envelopes as a `batch`.
pub fn seal(events: &[Envelope]) -> Result<Value> {
    match events {
        [] => Err(anyhow!("empty batch")),
        [one] => Ok(serde_json::to_value(one)?),
        many => {
            let last = many.last().expect("non-empty");
            let mut v = serde_json::to_value(last)?;
            v["kind"] = Value::String("batch".into());
            v["payload"] = json!({"events": many});
            Ok(v)
        }
    }
}

/// Ensures a single envelope fits within `max_bytes` when sealed. Drops heavy
/// optional payload fields if needed; returns `false` if it still cannot fit.
pub fn enforce_budget(env: &mut Envelope, max_bytes: usize) -> bool {
    if seal(std::slice::from_ref(env))
        .map(|v| v.to_string().len() <= max_bytes)
        .unwrap_or(false)
    {
        return true;
    }
    if let Some(update) = env
        .payload
        .get_mut("params")
        .and_then(|p| p.get_mut("update"))
        .and_then(Value::as_object_mut)
    {
        update.remove("rawInput");
        update.remove("rawOutput");
    }
    if let Some(map) = env.payload.as_object_mut() {
        if let Some(err) = map.get("error").and_then(Value::as_str) {
            let trimmed: String = err.chars().take(256).collect();
            map.insert("error".into(), Value::String(trimmed));
        }
    }
    seal(std::slice::from_ref(env))
        .map(|v| v.to_string().len() <= max_bytes)
        .unwrap_or(false)
}

/// Encrypts `plaintext` to `owner` via NIP-44 and signs a kind-24200 frame as `seat`.
pub fn build_frame(seat: &Keys, owner: &PublicKey, plaintext: &Value) -> Result<Event> {
    let content = buzz_core::observer::encrypt_observer_payload(seat, owner, plaintext)
        .map_err(|e| anyhow!("encrypt: {e}"))?;
    let builder: EventBuilder = buzz_sdk::build_agent_observer_frame(
        &owner.to_hex(),
        &seat.public_key().to_hex(),
        buzz_core::observer::OBSERVER_FRAME_TELEMETRY,
        &content,
    )
    .map_err(|e| anyhow!("frame: {e}"))?;
    builder
        .custom_created_at(Timestamp::now())
        .sign_with_keys(seat)
        .map_err(|e| anyhow!("sign: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(kind: &str) -> Envelope {
        Envelope {
            seq: 1,
            timestamp: "2026-12-01T12:00:00Z".into(),
            kind: kind.into(),
            agent_index: None,
            channel_id: Some("11111111-1111-4111-8111-111111111111".into()),
            session_id: Some("s".into()),
            turn_id: Some("t1".into()),
            started_at: None,
            payload: json!({}),
            summarize: None,
        }
    }

    #[test]
    fn frame_is_signed_by_seat_tagged_to_owner_and_decrypts() {
        let seat = Keys::generate();
        let owner = Keys::generate();
        let plain = seal(&[env("turn_started"), env("acp_read")]).unwrap();
        let ev = build_frame(&seat, &owner.public_key(), &plain).unwrap();
        assert_eq!(ev.kind.as_u16(), 24200);
        assert_eq!(ev.pubkey, seat.public_key());
        ev.verify().unwrap();
        let tags: Vec<Vec<String>> = ev.tags.iter().map(|t| t.as_slice().to_vec()).collect();
        assert!(tags.contains(&vec!["p".into(), owner.public_key().to_hex()]));
        assert!(tags.contains(&vec!["agent".into(), seat.public_key().to_hex()]));
        assert!(tags.contains(&vec!["frame".into(), "telemetry".into()]));
        let text = nostr::nips::nip44::decrypt(owner.secret_key(), &seat.public_key(), &ev.content)
            .unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["kind"], "batch");
        assert_eq!(v["payload"]["events"][0]["kind"], "turn_started");
        assert_eq!(v["payload"]["events"][0]["turnId"], "t1");
    }

    #[test]
    fn no_secret_reaches_the_frame_including_json_pem_and_urls() {
        let seat = Keys::generate();
        let owner = Keys::generate();
        let seat_secret = seat.secret_key().to_secret_hex();
        let input = json!({
            "command": format!(
                "BW_SESSION={} curl https://user:urlpass99@db.example.invalid -H 'Authorization: Bearer abcdefghijklmnop123' -H 'Authorization: Basic dXNlcjpwYXNz' -d key={seat_secret} sk-live1234567890 ghp_abcdefghijklmnopqrstuvwxyz0123 cfut_AbCdEfGhIjKlMnOpQrStUvWxYz",
                "A".repeat(86) + "=="
            ),
            "api_key": "json-secret-value-987",
            "password": "json-password-654",
            "pem": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG\n-----END PRIVATE KEY-----"
        });
        let mut e = env("acp_read");
        e.payload = tool_update("s", "c1", Some("Bash"), "pending", Some(&input), None);
        let plain = seal(&[e]).unwrap();
        let text = plain.to_string();
        for needle in [
            &seat_secret[..],
            "urlpass99",
            "abcdefghijklmnop123",
            "dXNlcjpwYXNz",
            "sk-live1234567890",
            "ghp_abcdefghij",
            "cfut_AbCdEfGh",
            "json-secret-value-987",
            "json-password-654",
            "MIIEvQIBADAN",
            &"A".repeat(86),
        ] {
            assert!(!text.contains(needle), "leaked {needle}");
        }
        let ev = build_frame(&seat, &owner.public_key(), &plain).unwrap();
        let wire = serde_json::to_string(&ev).unwrap();
        assert!(!wire.contains(&seat_secret));
    }

    #[test]
    fn scrub_truncates_to_one_kilobyte() {
        let s = scrub(&"x".repeat(5000));
        assert!(s.len() <= MAX_FIELD + '…'.len_utf8());
    }

    #[test]
    fn enforce_budget_rejects_unshrinkable_oversized_envelope() {
        let mut huge = env("acp_read");
        huge.payload = json!({"blob": "Z".repeat(70_000)});
        assert!(!enforce_budget(&mut huge, 60_000));
    }
}
