# buzz-seat-telemetry

`buzz-seat-telemetry` tails local agent harness transcripts (Claude Code, Codex, and Goose) hosted by Buzz Desktop and publishes live activity as NIP-44 encrypted kind-24200 observer frames signed per seat. Your other Buzz clients (Agent Activity and [Agent Fleet](https://github.com/Pagoda-Technology-Group/buzz-agent-fleet)) receive turns, tool calls, failures, heartbeats, and optional short summaries in real time.

## How this repository relates to `buzz-agent-fleet`

The telemetry daemon and the Buzz UI plugin live in separate repositories to preserve clean trust boundaries, independent builds, and single-license boundaries:

| Repository | Role | Where it runs | License | Required? |
| --- | --- | --- | --- | --- |
| [`Pagoda-Technology-Group/buzz-seat-telemetry`](https://github.com/Pagoda-Technology-Group/buzz-seat-telemetry) (this repo) | Rust daemon that tails local harness transcripts and publishes enriched kind-24200 frames | Only the host running your local Buzz agent seats | MIT | Optional (enriches Agent Fleet) |
| [`Pagoda-Technology-Group/buzz-agent-fleet`](https://github.com/Pagoda-Technology-Group/buzz-agent-fleet) | Zero-permission Buzz Desktop UI plugin (`megatech.agent-stats`) that renders the fleet dashboard and agent breakouts | Every Buzz Desktop client you view from (macOS, Linux, Windows) | Apache-2.0 | Yes (for the Agent Fleet UI) |

`buzz-agent-fleet` works standalone with Buzz's built-in observer telemetry. Running `buzz-seat-telemetry` on your seat host adds host labels, turn medium (`DM`, `#channel`, `Job`, `Solo chat`), 10-minute idle heartbeats, optional 7-word turn summaries, model IDs, token counts, retry/rate-limit metrics, and persisted failure diagnostics.

## Architecture

1. **Seat discovery:** Reads non-secret seat metadata (`identities.json`) and harness session routing files from Buzz Desktop's local data directory.
2. **Credential loading:** Loads seat signing keys through a pluggable `KeyProvider` (external credential helper via `BUZZ_TELEMETRY_KEY_CMD`, or Linux Secret Service read-only). Every loaded key is verified to derive its seat's declared public key before use.
3. **Fail-closed tailing:** Tails Claude Code JSONL transcripts (both built-in `buzz.claude-code` and `kvncrw.claude-subscription`), Codex rollout JSONL files, and Goose's SQLite `sessions.db` (read-only with busy timeout). Goose seats pinned in `BUZZ_AGY_SEATS` (exact pubkeys; typically the `gemini-cli` provider) run their turns inside the Antigravity CLI, so their turns come from agy's own per-conversation transcripts (`<brain>/<conversation>/.system_generated/logs/transcript.jsonl`, routed by the Buzz `<context>` block of each USER_INPUT, read untruncated from `transcript_full.jsonl`). Goose keeps only the prompt and a "Done." stub for those seats, so their Goose turns are skipped (Goose error rows still report runs that failed before agy started; suppression starts only once the seat has an attributed transcript). A run killed mid-turn ends as failed once agy's `conversation_summaries.db` no longer marks the conversation running.
4. **Secret scrubbing and budgeting:** Redacts PEM private keys, embedded URL credentials, Nostr `nsec1` keys, API tokens, JWTs, HTTP `Bearer`/`Basic` auth, and key-value secrets (including JSON `"api_key": "..."` pairs) before encryption or summarization. Envelopes are capped under the 65,535-byte observer limit so an oversized event cannot wedge a seat lane.
5. **Durable cursors:** Batches at most one frame per seat every 6 seconds and persists `cursors.json` atomically (`0600` in a `0700` directory) strictly behind relay `OK` acknowledgements.

## Prerequisites

- Rust 1.98+ (pinned via `rust-toolchain.toml`)
- Buzz Desktop with one or more local seats configured on this host
- On Linux: an unlocked Secret Service keyring or `BUZZ_TELEMETRY_KEY_CMD`
- On macOS/Windows: a credential helper configured via `BUZZ_TELEMETRY_KEY_CMD`

## Setup guide

### Step 1: Build and verify on the seat host

```sh
git clone https://github.com/Pagoda-Technology-Group/buzz-seat-telemetry.git
cd buzz-seat-telemetry
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```

The test suite includes unit tests and end-to-end tests (`tests/e2e.rs`) running against an in-process loopback NIP-42/NIP-OA WebSocket relay, a real SQLite Goose fixture, an HTTP mock summarizer (including redirect-attack verification), an external credential helper script, and the compiled binary.

Verify transcript parsing without publishing:

```sh
target/release/buzz-seat-telemetry dry-run 60
```

Test relay authentication for a single seat:

```sh
target/release/buzz-seat-telemetry probe-connect <SEAT_NAME> 30
```

### Step 2: Install and start the background service

Install as a hardened systemd user service on Linux:

```sh
install -Dm755 target/release/buzz-seat-telemetry ~/.local/lib/buzz-seat-telemetry/buzz-seat-telemetry
install -Dm644 systemd/buzz-seat-telemetry.service ~/.config/systemd/user/buzz-seat-telemetry.service
systemctl --user daemon-reload
systemctl --user enable --now buzz-seat-telemetry
```

Confirm frames are accepted by your relay:

```sh
journalctl --user -u buzz-seat-telemetry -f
```

Disable and remove:

```sh
systemctl --user disable --now buzz-seat-telemetry
```

### Step 3: Install the Agent Fleet UI plugin in Buzz Desktop

On every Buzz Desktop client where you want to view the fleet dashboard (including laptops that run no local seats):

1. Open **Settings → Plugins → Manage plugins → Add**.
2. Enter `https://github.com/Pagoda-Technology-Group/buzz-agent-fleet` under **Git or GitHub repository**, click **Find**, select **Agent Fleet**, and install.
3. Open **Agent fleet** from the Buzz sidebar and confirm your seats appear with host labels, underlying models, activity strips, and heartbeats.

## Configuration

All optional features fail closed and default off:

| Variable | Purpose | Default |
| --- | --- | --- |
| `RUST_LOG` | Tracing log filter | `info` |
| `BUZZ_SEAT_HOST` | Device label published in `payload.dash.host` | System hostname |
| `BUZZ_TELEMETRY_SEATS` | Comma-separated seat name or 64-hex pubkey allowlist | All supported seats |
| `BUZZ_TELEMETRY_KEY_CMD` | Executable invoked per seat (`BUZZ_SEAT_PUBKEY`, `BUZZ_SEAT_RELAY`, `BUZZ_SEAT_ACCOUNT`, `BUZZ_SEAT_NAME` in env) returning the hex secret key on stdout | Linux Secret Service |
| `BUZZ_TELEMETRY_SUMMARY_URL` | Opt-in OpenAI-compatible chat-completions URL (`https://` or loopback `http://` only) | Disabled |
| `BUZZ_TELEMETRY_SUMMARY_MODEL` | Model name for turn summaries | `local-fast` |
| `BUZZ_TELEMETRY_SUMMARY_KEY_CMD` | Executable returning the summarizer bearer token on stdout | Linux Secret Service (`buzz-seat-telemetry`/`summarizer`) |
| `BUZZ_APP_DATA_DIR` | Override Buzz Desktop data directory | OS standard app dir |
| `BUZZ_TELEMETRY_STATE_DIR` | Override directory for `cursors.json` and `summaries.json` | `~/.local/state/buzz-seat-telemetry` |
| `BUZZ_CLAUDE_PROJECTS_DIR` | Override Claude Code transcripts directory | `~/.claude/projects` |
| `BUZZ_CODEX_SESSIONS_DIR` | Override Codex sessions directory | `~/.local/share/buzz/codex-home/sessions` |
| `BUZZ_GOOSE_DB` | Override Goose SQLite database path | `~/.local/share/goose/sessions/sessions.db` |
| `BUZZ_AGY_SEATS` | Comma-separated Goose seat pubkeys whose turns are read from Antigravity transcripts; empty disables the source | (empty) |
| `BUZZ_AGY_SUMMARIES_DB` | Override agy's conversation_summaries.db | `<brain>/../conversation_summaries.db` |
| `BUZZ_AGY_BRAIN_DIR` | Override the Antigravity CLI conversation directory | `~/.gemini/antigravity-cli/brain` |

## Payload contract (`payload.dash` v1)

Turn-end frames (`turn_completed`, `turn_error`) carry an additive `payload.dash` object consumed by Agent Fleet views:

- `v`: `1`
- `medium`: `dm`, `channel`, `job`, or `solo`
- `channelName`: Channel name (omitted for `dm` and `job`)
- `result`: `ok` or `fail`
- `errorClass`: Coarse label (`gateway_429`, `gateway_auth`, `gateway_other`, `loop_guard`, `turn_limit`, `harness_exit`, `other`); never raw error text
- `summary`: Up to 7 words (optional follow-up frame when summarizer is enabled)
- `host`, `tools`, `workMs`, `model`, `tokIn`, `tokOut`, `tokCacheRead`, `tokCacheWrite`, `posts`, `retries`, `rateLimited`

Idle seats emit a `seat_heartbeat` frame (`turnId: null`, `payload.dash: { v: 1, heartbeat: true, host }`) every 10 minutes.

## Security

See [SECURITY.md](SECURITY.md) for the trust boundary, key-access model, and redaction guarantees.

## License

MIT License. See [LICENSE](LICENSE).

Documentation standard: googledev-style.
