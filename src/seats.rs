//! Seat identities loaded from Buzz Desktop's `identities.json` (non-secret
//! metadata) and optional allowlist filtering.

use anyhow::{anyhow, bail, Context, Result};
use nostr::Tag;
use serde::Deserialize;
use std::collections::HashSet;
use std::path::Path;

/// Service name under which Buzz Desktop stores agent keys in the OS keyring.
pub const KEY_SERVICE: &str = "xyz.block.buzz.desktop.agents";

#[derive(Debug, Clone, Deserialize)]
pub struct Seat {
    pub pubkey: String,
    pub relay: String,
    pub owner: String,
    /// NIP-OA owner attestation tag (JSON array text). Non-secret.
    pub auth: String,
    #[serde(rename = "type")]
    pub harness: String,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Harness {
    Claude,
    Codex,
    Goose,
    /// Native Antigravity ACP seats: turns live only in agy transcripts.
    Antigravity,
}

impl Seat {
    pub fn harness_kind(&self) -> Option<Harness> {
        match self.harness.as_str() {
            "buzz.claude-code/claude-code" | "kvncrw.claude-subscription/claude-subscription" => {
                Some(Harness::Claude)
            }
            "buzz.codex/codex" => Some(Harness::Codex),
            "buzz.goose/goose" => Some(Harness::Goose),
            "kvncrw.antigravity-acp/antigravity-acp" => Some(Harness::Antigravity),
            _ => None,
        }
    }

    pub fn auth_tag(&self) -> Result<Tag> {
        buzz_sdk::nip_oa::parse_auth_tag(&self.auth)
            .map_err(|e| anyhow!("seat {}: bad auth tag: {e}", self.name))
    }
}

/// Optional seat allowlist parsed from `BUZZ_TELEMETRY_SEATS` (comma-separated
/// seat names or 64-char hex pubkeys). Empty means all supported seats.
#[derive(Debug, Clone, Default)]
pub struct SeatFilter {
    allowed: HashSet<String>,
}

impl SeatFilter {
    pub fn parse(spec: &str) -> Self {
        let allowed = spec
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase())
            .collect();
        Self { allowed }
    }

    pub fn from_env() -> Self {
        std::env::var("BUZZ_TELEMETRY_SEATS")
            .map(|v| Self::parse(&v))
            .unwrap_or_default()
    }

    pub fn matches(&self, seat: &Seat) -> bool {
        if self.allowed.is_empty() {
            return true;
        }
        self.allowed.contains(&seat.name.to_ascii_lowercase())
            || self.allowed.contains(&seat.pubkey.to_ascii_lowercase())
    }
}

pub fn filter_seats(seats: Vec<Seat>, filter: &SeatFilter) -> Vec<Seat> {
    seats.into_iter().filter(|s| filter.matches(s)).collect()
}

pub fn load_seats(path: &Path) -> Result<Vec<Seat>> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let seats: Vec<Seat> = serde_json::from_str(&text).context("parse identities.json")?;
    for s in &seats {
        if s.pubkey.len() != 64 || !s.pubkey.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("seat {} has a malformed pubkey", s.name);
        }
        if s.owner.len() != 64 || !s.owner.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("seat {} has a malformed owner pubkey", s.name);
        }
        if !(s.relay.starts_with("wss://") || s.relay.starts_with("ws://")) {
            bail!("seat {} has an unsupported relay URL scheme", s.name);
        }
    }
    Ok(seats)
}

/// Buzz Desktop's credential account identifier for a seat:
/// `agent:<pubkey>-<sha256(relay)>`.
pub fn account(seat: &Seat) -> String {
    use sha2::{Digest, Sha256};
    format!(
        "agent:{}-{:x}",
        seat.pubkey,
        Sha256::digest(seat.relay.as_bytes())
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn account_derivation_matches_expected_sha256_format() {
        let pubkey = "a".repeat(64);
        let relay = "wss://relay.example.invalid";
        let seat = Seat {
            pubkey: pubkey.clone(),
            relay: relay.into(),
            owner: "b".repeat(64),
            auth: String::new(),
            harness: "buzz.claude-code/claude-code".into(),
            name: "Alpha".into(),
        };
        let expected = format!("agent:{pubkey}-{:x}", Sha256::digest(relay.as_bytes()));
        assert_eq!(account(&seat), expected);
        assert_eq!(seat.harness_kind(), Some(Harness::Claude));
    }

    #[test]
    fn filter_matches_by_name_or_pubkey_case_insensitively() {
        let s1 = Seat {
            pubkey: "a".repeat(64),
            relay: "wss://relay.example.invalid".into(),
            owner: "b".repeat(64),
            auth: String::new(),
            harness: "buzz.codex/codex".into(),
            name: "Alpha".into(),
        };
        let s2 = Seat {
            pubkey: "c".repeat(64),
            relay: "wss://relay.example.invalid".into(),
            owner: "b".repeat(64),
            auth: String::new(),
            harness: "buzz.goose/goose".into(),
            name: "Beta".into(),
        };
        let by_name = filter_seats(vec![s1.clone(), s2.clone()], &SeatFilter::parse("alpha"));
        assert_eq!(by_name.len(), 1);
        assert_eq!(by_name[0].name, "Alpha");

        let by_pk = filter_seats(vec![s1, s2], &SeatFilter::parse(&"C".repeat(64)));
        assert_eq!(by_pk.len(), 1);
        assert_eq!(by_pk[0].name, "Beta");
    }
}
