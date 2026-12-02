//! Pluggable credential providers for seat Nostr signing keys and optional
//! summarizer bearer tokens.
//!
//! Secret material is always held in `Zeroizing` wrappers, never passed on
//! command-line arguments, and every loaded seat key is cryptographically
//! verified to derive the seat's declared public key before use.

use crate::seats::{account, Seat};
use anyhow::{anyhow, bail, Context, Result};
use nostr::{Keys, SecretKey};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use zeroize::Zeroizing;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Abstraction for loading seat signing keys without coupling the bridge loop
/// to a single platform-specific keyring backend.
pub trait KeyProvider: Send + Sync {
    fn load_seat_keys<'a>(
        &'a self,
        seats: &'a [Seat],
    ) -> BoxFuture<'a, Result<HashMap<String, Keys>>>;
}

/// Validates that a hex secret key derives the expected seat pubkey.
pub fn parse_and_verify_seat_key(seat: &Seat, raw_hex: &str) -> Result<Keys> {
    let sk = SecretKey::from_hex(raw_hex.trim())
        .map_err(|_| anyhow!("seat {}: malformed secret key", seat.name))?;
    let keys = Keys::new(sk);
    if keys.public_key().to_hex() != seat.pubkey {
        bail!("seat {}: loaded key does not derive its pubkey", seat.name);
    }
    Ok(keys)
}

/// External credential-helper provider (`BUZZ_TELEMETRY_KEY_CMD`).
///
/// Invokes the configured executable once per seat with seat metadata in
/// environment variables (`BUZZ_SEAT_PUBKEY`, `BUZZ_SEAT_RELAY`,
/// `BUZZ_SEAT_ACCOUNT`, `BUZZ_SEAT_NAME`) and reads the 64-char hex secret key
/// from stdout. Empty stdout skips that seat; non-zero exit returns an error.
pub struct CommandKeyProvider {
    command: String,
}

impl CommandKeyProvider {
    pub fn new(command: String) -> Self {
        Self { command }
    }
}

impl KeyProvider for CommandKeyProvider {
    fn load_seat_keys<'a>(
        &'a self,
        seats: &'a [Seat],
    ) -> BoxFuture<'a, Result<HashMap<String, Keys>>> {
        Box::pin(async move {
            let mut out = HashMap::new();
            for seat in seats {
                let acct = account(seat);
                let output = tokio::process::Command::new(&self.command)
                    .env("BUZZ_SEAT_PUBKEY", &seat.pubkey)
                    .env("BUZZ_SEAT_RELAY", &seat.relay)
                    .env("BUZZ_SEAT_ACCOUNT", &acct)
                    .env("BUZZ_SEAT_NAME", &seat.name)
                    .output()
                    .await
                    .with_context(|| format!("run key provider {}", self.command))?;
                if !output.status.success() {
                    bail!(
                        "key provider exited with status {} for seat {}",
                        output.status,
                        seat.name
                    );
                }
                let raw = Zeroizing::new(output.stdout);
                let hex =
                    Zeroizing::new(String::from_utf8(raw.to_vec()).map_err(|_| {
                        anyhow!("seat {}: key provider output not utf-8", seat.name)
                    })?);
                if hex.trim().is_empty() {
                    tracing::warn!(seat = %seat.name, "key provider returned no key; seat skipped");
                    continue;
                }
                let keys = parse_and_verify_seat_key(seat, &hex)?;
                out.insert(seat.pubkey.clone(), keys);
            }
            Ok(out)
        })
    }
}

/// In-memory key provider for tests. Still verifies key-to-pubkey derivation.
pub struct StaticKeyProvider {
    keys: HashMap<String, Keys>,
}

impl StaticKeyProvider {
    pub fn new(keys: HashMap<String, Keys>) -> Self {
        Self { keys }
    }
}

impl KeyProvider for StaticKeyProvider {
    fn load_seat_keys<'a>(
        &'a self,
        seats: &'a [Seat],
    ) -> BoxFuture<'a, Result<HashMap<String, Keys>>> {
        Box::pin(async move {
            let mut out = HashMap::new();
            for seat in seats {
                if let Some(k) = self.keys.get(&seat.pubkey) {
                    if k.public_key().to_hex() != seat.pubkey {
                        bail!("seat {}: static key does not derive its pubkey", seat.name);
                    }
                    out.insert(seat.pubkey.clone(), k.clone());
                }
            }
            Ok(out)
        })
    }
}

/// Linux Secret Service (D-Bus) provider reading Buzz Desktop's existing
/// `xyz.block.buzz.desktop.agents` keyring entries, read-only.
#[cfg(target_os = "linux")]
pub struct SecretServiceKeyProvider;

#[cfg(target_os = "linux")]
impl KeyProvider for SecretServiceKeyProvider {
    fn load_seat_keys<'a>(
        &'a self,
        seats: &'a [Seat],
    ) -> BoxFuture<'a, Result<HashMap<String, Keys>>> {
        Box::pin(async move {
            use crate::seats::KEY_SERVICE;
            use secret_service::{EncryptionType, SecretService};
            let ss = SecretService::connect(EncryptionType::Dh)
                .await
                .context("connect to Linux Secret Service")?;
            let mut out = HashMap::new();
            for seat in seats {
                let acct = account(seat);
                let found = ss
                    .search_items(HashMap::from([
                        ("service", KEY_SERVICE),
                        ("username", acct.as_str()),
                        ("target", "default"),
                    ]))
                    .await
                    .context("search agent key in Secret Service")?;
                let mut items = found.unlocked.into_iter();
                let (Some(item), None) = (items.next(), items.next()) else {
                    tracing::warn!(seat = %seat.name, "no single unlocked key item for this seat");
                    continue;
                };
                let secret = Zeroizing::new(item.get_secret().await?);
                let hex = Zeroizing::new(
                    String::from_utf8(secret.to_vec()).map_err(|_| anyhow!("key not utf-8"))?,
                );
                let keys = parse_and_verify_seat_key(seat, &hex)?;
                out.insert(seat.pubkey.clone(), keys);
            }
            Ok(out)
        })
    }
}

/// Builds the default platform key provider: uses `BUZZ_TELEMETRY_KEY_CMD` if
/// set, otherwise Linux Secret Service on Linux, or returns an actionable error
/// on other platforms instructing the operator to configure `BUZZ_TELEMETRY_KEY_CMD`.
pub fn default_provider() -> Result<Box<dyn KeyProvider>> {
    if let Ok(cmd) = std::env::var("BUZZ_TELEMETRY_KEY_CMD") {
        let trimmed = cmd.trim();
        if !trimmed.is_empty() {
            return Ok(Box::new(CommandKeyProvider::new(trimmed.to_string())));
        }
    }
    #[cfg(target_os = "linux")]
    {
        Ok(Box::new(SecretServiceKeyProvider))
    }
    #[cfg(not(target_os = "linux"))]
    {
        bail!(
            "no native keyring backend on this OS; set BUZZ_TELEMETRY_KEY_CMD to a credential helper executable"
        )
    }
}

/// Loads an optional summarizer bearer token from `BUZZ_TELEMETRY_SUMMARY_KEY_CMD`
/// or (on Linux) from the Secret Service entry (`service=buzz-seat-telemetry`,
/// `account=summarizer`). Never reads secrets from argv.
pub async fn load_summarizer_key() -> Option<Zeroizing<String>> {
    if let Ok(cmd) = std::env::var("BUZZ_TELEMETRY_SUMMARY_KEY_CMD") {
        let trimmed = cmd.trim();
        if !trimmed.is_empty() {
            let output = tokio::process::Command::new(trimmed).output().await.ok()?;
            if !output.status.success() {
                tracing::warn!(
                    "BUZZ_TELEMETRY_SUMMARY_KEY_CMD exited with {}",
                    output.status
                );
                return None;
            }
            let raw = Zeroizing::new(output.stdout);
            let s = Zeroizing::new(String::from_utf8(raw.to_vec()).ok()?.trim().to_string());
            return (!s.is_empty()).then_some(s);
        }
    }
    #[cfg(target_os = "linux")]
    {
        use secret_service::{EncryptionType, SecretService};
        let ss = SecretService::connect(EncryptionType::Dh).await.ok()?;
        let found = ss
            .search_items(HashMap::from([
                ("service", crate::dash::KEY_SERVICE),
                ("account", crate::dash::KEY_ACCOUNT),
            ]))
            .await
            .ok()?;
        let item = found.unlocked.into_iter().next()?;
        let secret = Zeroizing::new(item.get_secret().await.ok()?);
        let s = Zeroizing::new(String::from_utf8(secret.to_vec()).ok()?.trim().to_string());
        (!s.is_empty()).then_some(s)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}
