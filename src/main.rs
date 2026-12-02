//! CLI entry point for `buzz-seat-telemetry`.

use anyhow::{anyhow, Result};
use buzz_seat_telemetry::keys;
use buzz_seat_telemetry::run::{Bridge, Paths};
use buzz_seat_telemetry::seats::{filter_seats, load_seats, SeatFilter};
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

fn print_help() {
    println!(
        "buzz-seat-telemetry {}

Publishes local Buzz desktop agent seat activity as encrypted kind-24200
observer frames signed per seat.

USAGE:
    buzz-seat-telemetry run
    buzz-seat-telemetry dry-run [SECONDS]
    buzz-seat-telemetry probe-connect SEAT [SECONDS]
    buzz-seat-telemetry --help

ENVIRONMENT:
    RUST_LOG                       Log filter (default: info)
    BUZZ_SEAT_HOST                 Device label carried in dash.host (default: hostname)
    BUZZ_TELEMETRY_SEATS           Optional comma-separated seat name or pubkey allowlist
    BUZZ_TELEMETRY_KEY_CMD         External credential helper executable (cross-platform)
    BUZZ_TELEMETRY_SUMMARY_URL     Optional OpenAI-compatible endpoint (https or loopback http)
    BUZZ_TELEMETRY_SUMMARY_MODEL   Summary model name (default: local-fast)
    BUZZ_TELEMETRY_SUMMARY_KEY_CMD Optional credential helper for summary bearer token
    BUZZ_APP_DATA_DIR              Override Buzz Desktop data directory
    BUZZ_TELEMETRY_STATE_DIR       Override state directory for cursors/summaries
    BUZZ_CLAUDE_PROJECTS_DIR       Override Claude Code transcripts directory
    BUZZ_CODEX_SESSIONS_DIR        Override Codex sessions directory
    BUZZ_GOOSE_DB                  Override Goose sessions.db path",
        env!("CARGO_PKG_VERSION")
    );
}

#[tokio::main]
async fn main() -> Result<()> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
    let _ = rustls::crypto::ring::default_provider().install_default();

    let args: Vec<String> = std::env::args().collect();
    let home = PathBuf::from(std::env::var("HOME").unwrap_or_default());
    let paths = Paths::default_for(&home);

    match args.get(1).map(String::as_str) {
        Some("-h") | Some("--help") | Some("help") => {
            print_help();
            Ok(())
        }
        Some("probe-connect") => {
            let name = args.get(2).ok_or_else(|| {
                anyhow!("usage: buzz-seat-telemetry probe-connect SEAT [SECONDS]")
            })?;
            let secs: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(120);
            let seat_filter = SeatFilter::from_env();
            let seat = filter_seats(load_seats(&paths.identities)?, &seat_filter)
                .into_iter()
                .find(|s| &s.name == name)
                .ok_or_else(|| anyhow!("no matching seat {name}"))?;
            let provider = keys::default_provider()?;
            let loaded = provider.load_seat_keys(std::slice::from_ref(&seat)).await?;
            let k = loaded
                .get(&seat.pubkey)
                .ok_or_else(|| anyhow!("no key for {name}"))?;
            let tag = seat.auth_tag()?;
            let conn = buzz_ws_client::NostrWsConnection::connect_authenticated(
                &seat.relay,
                k,
                Some(&tag),
            )
            .await?;
            tracing::info!(seat = %seat.name, "authenticated; holding {secs}s");
            tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
            conn.disconnect().await.ok();
            tracing::info!("released");
            Ok(())
        }
        Some("dry-run") => {
            let secs: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(60);
            let provider = keys::default_provider()?;
            let seat_filter = SeatFilter::from_env();
            Bridge::new(paths, provider.as_ref(), &seat_filter)
                .await?
                .dry_run(secs)
                .await
        }
        Some("run") => {
            let provider = keys::default_provider()?;
            let seat_filter = SeatFilter::from_env();
            Bridge::new(paths, provider.as_ref(), &seat_filter)
                .await?
                .run()
                .await
        }
        _ => {
            print_help();
            Err(anyhow!("unknown or missing subcommand"))
        }
    }
}
