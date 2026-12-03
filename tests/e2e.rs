//! End-to-end tests for buzz-seat-telemetry.
//!
//! Exercises the real bridge loop, real SQLite/JSONL tailers, real NIP-42 + NIP-OA
//! WebSocket relay authentication, real NIP-44 encryption/decryption, real HTTP
//! summarizer (including redirect-attack defense), real external key-provider
//! commands, file permission enforcement, and the compiled CLI binary.

use buzz_seat_telemetry::dash::{build_http_client, SummaryConfig};
use buzz_seat_telemetry::frame::Envelope;
use buzz_seat_telemetry::keys::{CommandKeyProvider, KeyProvider, StaticKeyProvider};
use buzz_seat_telemetry::run::{Bridge, BridgeConfig, Paths};
use buzz_seat_telemetry::seats::{filter_seats, Seat, SeatFilter};
use futures_util::{SinkExt, StreamExt};
use nostr::{Event, Keys};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

/// Minimal real NIP-42 + kind-24200 WebSocket test relay on loopback.
struct MockRelay {
    url: String,
    events: Arc<Mutex<Vec<Event>>>,
    auth_events: Arc<Mutex<Vec<Event>>>,
    reject_next: Arc<AtomicUsize>,
    shutdown: tokio::sync::oneshot::Sender<()>,
}

impl MockRelay {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind relay");
        let addr = listener.local_addr().expect("local_addr");
        let url = format!("ws://{addr}");
        let events = Arc::new(Mutex::new(Vec::new()));
        let auth_events = Arc::new(Mutex::new(Vec::new()));
        let reject_next = Arc::new(AtomicUsize::new(0));
        let (tx, mut rx) = tokio::sync::oneshot::channel();

        let events_c = events.clone();
        let auth_c = auth_events.clone();
        let reject_c = reject_next.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        let events = events_c.clone();
                        let auth_events = auth_c.clone();
                        let reject_next = reject_c.clone();
                        tokio::spawn(async move {
                            let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                                return;
                            };
                            let challenge = "e2e-test-challenge-001";
                            let _ = ws.send(Message::Text(json!(["AUTH", challenge]).to_string().into())).await;
                            let mut authed = false;
                            while let Some(Ok(msg)) = ws.next().await {
                                let Message::Text(text) = msg else { continue };
                                let Ok(arr) = serde_json::from_str::<Vec<Value>>(&text) else { continue };
                                match arr.first().and_then(Value::as_str) {
                                    Some("AUTH") => {
                                        if let Some(ev_val) = arr.get(1) {
                                            if let Ok(ev) = serde_json::from_value::<Event>(ev_val.clone()) {
                                                let ok = ev.verify().is_ok();
                                                let id = ev.id.to_hex();
                                                if ok {
                                                    authed = true;
                                                    auth_events.lock().unwrap().push(ev);
                                                }
                                                let _ = ws.send(Message::Text(json!(["OK", id, ok, ""]).to_string().into())).await;
                                            }
                                        }
                                    }
                                    Some("EVENT") => {
                                        if let Some(ev_val) = arr.get(1) {
                                            if let Ok(ev) = serde_json::from_value::<Event>(ev_val.clone()) {
                                                let id = ev.id.to_hex();
                                                if !authed || ev.verify().is_err() {
                                                    let _ = ws.send(Message::Text(json!(["OK", id, false, "unauthenticated"]).to_string().into())).await;
                                                    continue;
                                                }
                                                let prev = reject_next.load(Ordering::SeqCst);
                                                if prev > 0 && reject_next.compare_exchange(prev, prev - 1, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                                                    let _ = ws.send(Message::Text(json!(["OK", id, false, "rate-limited"]).to_string().into())).await;
                                                    continue;
                                                }
                                                events.lock().unwrap().push(ev);
                                                let _ = ws.send(Message::Text(json!(["OK", id, true, ""]).to_string().into())).await;
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        });
                    }
                }
            }
        });

        Self {
            url,
            events,
            auth_events,
            reject_next,
            shutdown: tx,
        }
    }

    fn events(&self) -> Vec<Event> {
        self.events.lock().unwrap().clone()
    }

    fn auth_count(&self) -> usize {
        self.auth_events.lock().unwrap().len()
    }

    fn stop(self) {
        let _ = self.shutdown.send(());
    }
}

fn decrypt_envelopes(owner: &Keys, ev: &Event) -> Vec<Value> {
    let text = nostr::nips::nip44::decrypt(owner.secret_key(), &ev.pubkey, &ev.content)
        .expect("nip44 decrypt");
    let v: Value = serde_json::from_str(&text).expect("json payload");
    if v["kind"] == "batch" {
        v["payload"]["events"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    } else {
        vec![v]
    }
}

fn make_auth_tag_json(owner: &Keys, seat: &Keys) -> String {
    buzz_sdk::nip_oa::compute_auth_tag(owner, &seat.public_key(), "").expect("compute auth tag")
}

fn make_seat(name: &str, harness: &str, seat: &Keys, owner: &Keys, relay: &str) -> Seat {
    Seat {
        pubkey: seat.public_key().to_hex(),
        relay: relay.to_string(),
        owner: owner.public_key().to_hex(),
        auth: make_auth_tag_json(owner, seat),
        harness: harness.to_string(),
        name: name.to_string(),
    }
}

fn test_paths(root: &Path) -> Paths {
    Paths {
        identities: root.join("identities.json"),
        state_dir: root.join("state"),
        claude_projects: root.join("claude-projects"),
        codex_sessions: root.join("codex-sessions"),
        goose_db: root.join("goose/sessions.db"),
        agy_brain: root.join("agy/brain"),
        cursors: root.join("telemetry-state/cursors.json"),
        summaries: root.join("telemetry-state/summaries.json"),
    }
}

fn fast_config() -> BridgeConfig {
    BridgeConfig {
        min_gap: Duration::from_millis(40),
        backoff: Duration::from_millis(80),
        idle_close: Duration::from_secs(60),
        heartbeat_every: Duration::from_secs(600),
        goose_final_grace: Duration::from_millis(250),
        summary: None,
    }
}

async fn start_mock_summarizer(reply_text: &'static str) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let addr = listener.local_addr().unwrap();
    let seen_bodies = Arc::new(Mutex::new(Vec::new()));
    let bodies_c = seen_bodies.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let bodies = bodies_c.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                if let Some((_, body)) = req.split_once("\r\n\r\n") {
                    bodies.lock().unwrap().push(body.to_string());
                }
                let json_body = json!({
                    "choices": [{"message": {"content": reply_text}}]
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    json_body.len(),
                    json_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}/v1/chat/completions"), seen_bodies)
}

#[tokio::test]
async fn e2e_multi_harness_scrub_encrypt_relay_summarize_and_permissions() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().expect("tempdir");
    let paths = test_paths(dir.path());
    std::fs::create_dir_all(&paths.state_dir).unwrap();
    std::fs::create_dir_all(paths.claude_projects.join("proj-a")).unwrap();
    std::fs::create_dir_all(paths.codex_sessions.join("2026/12/02")).unwrap();
    std::fs::create_dir_all(paths.goose_db.parent().unwrap()).unwrap();

    let relay = MockRelay::start().await;
    let (sum_url, sum_bodies) = start_mock_summarizer("Checked status and cleaned secrets").await;

    let owner = Keys::generate();
    let claude_keys = Keys::generate();
    let codex_keys = Keys::generate();
    let goose_keys = Keys::generate();

    let seats = vec![
        make_seat(
            "Alpha",
            "buzz.claude-code/claude-code",
            &claude_keys,
            &owner,
            &relay.url,
        ),
        make_seat("Beta", "buzz.codex/codex", &codex_keys, &owner, &relay.url),
        make_seat("Gamma", "buzz.goose/goose", &goose_keys, &owner, &relay.url),
    ];
    let mut key_map = HashMap::new();
    key_map.insert(claude_keys.public_key().to_hex(), claude_keys.clone());
    key_map.insert(codex_keys.public_key().to_hex(), codex_keys.clone());
    key_map.insert(goose_keys.public_key().to_hex(), goose_keys.clone());

    let ch_id = "11111111-1111-4111-8111-111111111111";
    let thread_root = "a".repeat(64);

    // Stock buzz.claude-code session file: buzz.claude-code.sessions.v1:<seat_pubkey>
    let claude_state_name = format!(
        "buzz.claude-code.sessions.v1%3A{}",
        claude_keys.public_key().to_hex()
    );
    std::fs::write(
        paths.state_dir.join(claude_state_name),
        json!({
            format!("{ch_id}/{thread_root}"): { "id": "sess-claude-1", "at": 1700000000000i64 }
        })
        .to_string(),
    )
    .unwrap();

    // Codex session file
    let codex_thread = "22222222-2222-4222-8222-222222222222";
    let codex_state_name = format!(
        "buzz.codex.sessions.v20%3Ar%3Ao%3A{}",
        codex_keys.public_key().to_hex()
    );
    std::fs::write(
        paths.state_dir.join(codex_state_name),
        json!({
            json!([ch_id, thread_root]).to_string(): { "threadId": codex_thread }
        })
        .to_string(),
    )
    .unwrap();

    // Goose SQLite database created BEFORE priming (empty initially)
    {
        let db = rusqlite::Connection::open(&paths.goose_db).unwrap();
        db.execute_batch(
            "CREATE TABLE session_tags (session_id TEXT, key TEXT, value TEXT);
             CREATE TABLE messages (id INTEGER PRIMARY KEY, session_id TEXT, role TEXT, content_json TEXT, created_timestamp INTEGER);",
        )
        .unwrap();
    }

    let mut cfg = fast_config();
    cfg.summary = Some(SummaryConfig {
        endpoint: sum_url,
        model: "test-fast".into(),
        key: zeroize::Zeroizing::new("summary-bearer-secret-999".into()),
    });

    let mut bridge = Bridge::from_parts_with_config(paths.clone(), seats, key_map, cfg).unwrap();
    bridge.prime().unwrap();

    // Inject rich realistic secrets into Claude transcript after prime()
    let secret_json_api = "super_secret_json_key_424242";
    let secret_url_pw = "ultraSecretDbPass99";
    let secret_pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCtest\n-----END PRIVATE KEY-----";
    let secret_cf = "cfut_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
    let secret_boundary = "sk-boundarySecretSpanning1024Bytes9999";
    let now_ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let now_unix = chrono::Utc::now().timestamp();

    // Boundary-spanning secret across byte 1024 in a single unbroken token-rich message
    let long_msg = format!("{} {} done", "x".repeat(1018), secret_boundary);

    let claude_lines = [
        json!({
            "type": "user",
            "timestamp": now_ts,
            "promptId": "turn-c1",
            "message": {"content": format!("<context>\nScope: thread\nChannel: engineering (#{ch_id})\n</context>\n<mention>\nhi\n</mention>")}
        }),
        json!({
            "type": "assistant",
            "timestamp": now_ts,
            "message": {
                "id": "msg-1",
                "model": "claude-test-1",
                "usage": {"input_tokens": 10, "output_tokens": 25, "cache_read_input_tokens": 100, "cache_creation_input_tokens": 5},
                "content": [{
                    "type": "tool_use",
                    "id": "call-1",
                    "name": "Bash",
                    "input": {
                        "command": format!("curl https://alice:{secret_url_pw}@db.example.invalid -H 'Basic dXNlcjpwYXNzMTIz' {secret_cf}"),
                        "api_key": secret_json_api,
                        "pem": secret_pem
                    }
                }],
                "stop_reason": "tool_use"
            }
        }),
        json!({
            "type": "user",
            "timestamp": now_ts,
            "promptId": "turn-c1",
            "message": {"content": [{"type": "tool_result", "tool_use_id": "call-1", "content": format!("{{\"password\":\"{secret_json_api}\"}}")}]}
        }),
        json!({
            "type": "assistant",
            "timestamp": now_ts,
            "message": {
                "id": "msg-2",
                "model": "claude-test-1",
                "usage": {"input_tokens": 5, "output_tokens": 15},
                "content": [{"type": "text", "text": long_msg}],
                "stop_reason": "end_turn"
            }
        }),
    ];
    let claude_path = paths.claude_projects.join("proj-a/sess-claude-1.jsonl");
    std::fs::write(
        &claude_path,
        claude_lines
            .iter()
            .map(|v| format!("{v}\n"))
            .collect::<String>(),
    )
    .unwrap();

    // Write Codex rollout
    let codex_path = paths
        .codex_sessions
        .join(format!("2026/12/02/rollout-2026-{codex_thread}.jsonl"));
    let codex_lines = [
        json!({"timestamp": now_ts, "type": "event_msg", "payload": {"type": "task_started", "turn_id": "turn-x1"}}),
        json!({"timestamp": now_ts, "type": "turn_context", "payload": {"turn_id": "turn-x1", "model": "codex-test-1"}}),
        json!({"timestamp": now_ts, "type": "event_msg", "payload": {"type": "task_complete", "turn_id": "turn-x1", "last_agent_message": "Finished checks"}}),
    ];
    std::fs::write(
        &codex_path,
        codex_lines
            .iter()
            .map(|v| format!("{v}\n"))
            .collect::<String>(),
    )
    .unwrap();

    // Insert Goose turn rows
    {
        let db = rusqlite::Connection::open(&paths.goose_db).unwrap();
        db.execute(
            "INSERT INTO session_tags VALUES (?1, 'buzz.agent', ?2)",
            rusqlite::params!["gs1", goose_keys.public_key().to_hex()],
        )
        .unwrap();
        db.execute(
            "INSERT INTO session_tags VALUES (?1, 'buzz.conversation', ?2)",
            rusqlite::params!["gs1", format!("{ch_id}/{thread_root}")],
        )
        .unwrap();
        db.execute(
            "INSERT INTO messages VALUES (1, 'gs1', 'user', ?1, ?2)",
            rusqlite::params![json!([{"type":"text","text":"ping"}]).to_string(), now_unix],
        )
        .unwrap();
        db.execute(
            "INSERT INTO messages VALUES (2, 'gs1', 'assistant', ?1, ?2)",
            rusqlite::params![
                json!([{"type":"error","kind":"other","message":"Server error (503)"}]).to_string(),
                now_unix + 1
            ],
        )
        .unwrap();
    }

    // Drive several poll/summary/publish cycles
    for _ in 0..8 {
        bridge.step().await;
        tokio::time::sleep(Duration::from_millis(60)).await;
    }

    let events = relay.events();
    assert!(
        relay.auth_count() >= 3,
        "all 3 seats must NIP-42 authenticate"
    );
    assert!(
        events.len() >= 3,
        "expected frames from all 3 harnesses, got {}",
        events.len()
    );

    let mut all_decrypted = Vec::new();
    let mut raw_wire = String::new();
    for ev in &events {
        assert_eq!(ev.kind.as_u16(), 24200);
        ev.verify().expect("valid signature");
        raw_wire.push_str(&serde_json::to_string(ev).unwrap());
        all_decrypted.extend(decrypt_envelopes(&owner, ev));
    }

    // Verify all 3 harnesses delivered their turn ends
    let claude_ends: Vec<&Value> = all_decrypted
        .iter()
        .filter(|e| e["turnId"] == "turn-c1" && e["kind"] == "turn_completed")
        .collect();
    assert!(
        !claude_ends.is_empty(),
        "stock buzz.claude-code turn must be published"
    );
    assert_eq!(claude_ends[0]["payload"]["dash"]["model"], "claude-test-1");
    assert_eq!(
        claude_ends[0]["payload"]["dash"]["channelName"],
        "engineering"
    );
    assert!(
        claude_ends
            .iter()
            .any(|e| e["payload"]["dash"]["summary"] == "Checked status and cleaned secrets"),
        "expected summary follow-up frame"
    );

    assert!(
        all_decrypted
            .iter()
            .any(|e| e["turnId"] == "turn-x1" && e["kind"] == "turn_completed"),
        "codex turn must be published"
    );
    assert!(
        all_decrypted.iter().any(|e| e["turnId"] == "gs1:1"
            && e["kind"] == "turn_error"
            && e["payload"]["dash"]["errorClass"] == "gateway_other"),
        "goose error turn must be published"
    );

    // CRITICAL SECURITY ASSERTION: zero secrets anywhere on wire, decrypted frames, summarizer requests, or disk!
    let decrypted_dump = serde_json::to_string(&all_decrypted).unwrap();
    let sum_dump = sum_bodies.lock().unwrap().join("\n");
    let cursors_disk = std::fs::read_to_string(&paths.cursors).unwrap();
    let summaries_disk = std::fs::read_to_string(&paths.summaries).unwrap();
    for needle in [
        secret_json_api,
        secret_url_pw,
        "MIIEvQIBADAN",
        "dXNlcjpwYXNzMTIz",
        secret_cf,
        secret_boundary,
        "summary-bearer-secret-999",
    ] {
        assert!(
            !raw_wire.contains(needle),
            "secret leaked in raw wire: {needle}"
        );
        assert!(
            !decrypted_dump.contains(needle),
            "secret leaked in decrypted frame: {needle}"
        );
        assert!(
            !sum_dump.contains(needle),
            "secret leaked to summarizer: {needle}"
        );
        assert!(
            !cursors_disk.contains(needle),
            "secret leaked in cursors.json: {needle}"
        );
        assert!(
            !summaries_disk.contains(needle),
            "secret leaked in summaries.json: {needle}"
        );
    }

    // Verify 0600 file permissions on state files (Unix)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let c_mode = std::fs::metadata(&paths.cursors)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let s_mode = std::fs::metadata(&paths.summaries)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let d_mode = std::fs::metadata(paths.cursors.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(c_mode, 0o600, "cursors.json must be 0600");
        assert_eq!(s_mode, 0o600, "summaries.json must be 0600");
        assert_eq!(d_mode, 0o700, "state directory must be 0700");
    }

    bridge.shutdown_connections().await;
    relay.stop();
}

#[tokio::test]
async fn e2e_summarizer_refuses_redirects_and_non_loopback_http() {
    // 1. URL validation rejects non-loopback plain HTTP
    assert!(
        SummaryConfig::validate_endpoint("http://example.invalid/v1/chat/completions").is_err()
    );
    assert!(
        SummaryConfig::validate_endpoint("https://api.example.invalid/v1/chat/completions").is_ok()
    );
    assert!(SummaryConfig::validate_endpoint("http://127.0.0.1:8080/v1/chat/completions").is_ok());
    assert!(SummaryConfig::validate_endpoint("http://localhost:8080/v1/chat/completions").is_ok());

    // 2. Trap server that must NEVER receive a redirected request
    let trap_hit = Arc::new(AtomicBool::new(false));
    let trap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trap_addr = trap_listener.local_addr().unwrap();
    let trap_hit_c = trap_hit.clone();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = trap_listener.accept().await {
            trap_hit_c.store(true, Ordering::SeqCst);
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .await;
        }
    });

    // 3. Redirecting server
    let redir_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redir_addr = redir_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = redir_listener.accept().await {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{trap_addr}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });

    let client = build_http_client().expect("http client");
    let cfg = SummaryConfig {
        endpoint: format!("http://{redir_addr}/v1/chat/completions"),
        model: "test-model".into(),
        key: zeroize::Zeroizing::new("secret-token-must-not-redirect".into()),
    };
    let err = buzz_seat_telemetry::dash::summarize(&client, &cfg, "Last message: hello").await;
    assert!(
        err.is_err(),
        "302 redirect must be treated as error, not followed"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !trap_hit.load(Ordering::SeqCst),
        "redirect target must NEVER be contacted"
    );
}

#[tokio::test]
async fn e2e_relay_refusal_restart_durability_and_zero_replay() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    std::fs::create_dir_all(&paths.state_dir).unwrap();
    std::fs::create_dir_all(paths.claude_projects.join("p")).unwrap();

    let relay = MockRelay::start().await;
    // Reject the very first EVENT publish
    relay.reject_next.store(1, Ordering::SeqCst);

    let owner = Keys::generate();
    let seat_keys = Keys::generate();
    let seat = make_seat(
        "Durable",
        "buzz.claude-code/claude-code",
        &seat_keys,
        &owner,
        &relay.url,
    );
    let ch_id = "33333333-3333-4333-8333-333333333333";

    std::fs::write(
        paths.state_dir.join(format!(
            "buzz.claude-code.sessions.v1%3A{}",
            seat_keys.public_key().to_hex()
        )),
        json!({ ch_id: { "id": "sess-dur" } }).to_string(),
    )
    .unwrap();

    let key_map = HashMap::from([(seat_keys.public_key().to_hex(), seat_keys.clone())]);
    let mut b1 = Bridge::from_parts_with_config(
        paths.clone(),
        vec![seat.clone()],
        key_map.clone(),
        fast_config(),
    )
    .unwrap();
    b1.prime().unwrap();

    let now_ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let t_path = paths.claude_projects.join("p/sess-dur.jsonl");
    std::fs::write(
        &t_path,
        format!(
            "{}\n",
            json!({"type":"user","timestamp":now_ts,"promptId":"p-dur","message":{"content":"go"}})
        ),
    )
    .unwrap();

    // First attempt is rejected by relay; persist cursors and simulate crash
    b1.step().await;
    b1.persist();
    assert_eq!(relay.events().len(), 0, "first publish was refused");
    b1.shutdown_connections().await;
    drop(b1);

    // Second life: restarts from saved cursor (at 0 because unacked), rereads and succeeds
    let mut b2 = Bridge::from_parts_with_config(
        paths.clone(),
        vec![seat.clone()],
        key_map.clone(),
        fast_config(),
    )
    .unwrap();
    b2.prime().unwrap();
    b2.step().await;
    assert_eq!(
        relay.events().len(),
        1,
        "restarted bridge must deliver unacked record"
    );
    b2.shutdown_connections().await;
    drop(b2);

    // Third life: restarts after durable ACK -> replays NOTHING
    let mut b3 =
        Bridge::from_parts_with_config(paths.clone(), vec![seat], key_map, fast_config()).unwrap();
    b3.prime().unwrap();
    b3.step().await;
    assert_eq!(
        relay.events().len(),
        1,
        "no duplicate replay after durable ACK"
    );
    b3.shutdown_connections().await;
    relay.stop();
}

#[tokio::test]
async fn e2e_oversized_single_envelope_does_not_wedge_lane() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    let relay = MockRelay::start().await;

    let owner = Keys::generate();
    let seat_keys = Keys::generate();
    let seat = make_seat(
        "NoWedge",
        "buzz.claude-code/claude-code",
        &seat_keys,
        &owner,
        &relay.url,
    );
    let key_map = HashMap::from([(seat_keys.public_key().to_hex(), seat_keys.clone())]);

    let mut bridge =
        Bridge::from_parts_with_config(paths, vec![seat], key_map, fast_config()).unwrap();
    let now_ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    // Queue a pathological 80 KB envelope followed by a normal envelope
    let huge_env = Envelope {
        seq: 0,
        timestamp: now_ts.clone(),
        kind: "acp_read".into(),
        agent_index: None,
        channel_id: None,
        session_id: Some("s".into()),
        turn_id: Some("t-huge".into()),
        started_at: None,
        payload: json!({"unshrinkable": "Z".repeat(80_000)}),
        summarize: None,
    };
    let good_env = Envelope {
        seq: 0,
        timestamp: now_ts,
        kind: "turn_started".into(),
        agent_index: None,
        channel_id: None,
        session_id: Some("s".into()),
        turn_id: Some("t-good".into()),
        started_at: None,
        payload: json!({}),
        summarize: None,
    };

    bridge.enqueue_raw(&seat_keys.public_key().to_hex(), "src", 0, huge_env);
    bridge.enqueue_raw(&seat_keys.public_key().to_hex(), "src", 10, good_env);

    for _ in 0..4 {
        bridge.step().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let events = relay.events();
    assert!(
        !events.is_empty(),
        "lane must not wedge on oversized envelope"
    );
    let decrypted: Vec<Value> = events
        .iter()
        .flat_map(|ev| decrypt_envelopes(&owner, ev))
        .collect();
    assert!(
        decrypted.iter().any(|e| e["turnId"] == "t-good"),
        "normal envelope after oversized one must be delivered"
    );

    bridge.shutdown_connections().await;
    relay.stop();
}

#[cfg(unix)]
#[tokio::test]
async fn e2e_command_key_provider_and_seat_allowlist() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let owner = Keys::generate();
    let s1 = Keys::generate();
    let s2 = Keys::generate();
    let seat1 = make_seat(
        "Allowed",
        "buzz.codex/codex",
        &s1,
        &owner,
        "wss://relay.example.invalid",
    );
    let seat2 = make_seat(
        "Blocked",
        "buzz.codex/codex",
        &s2,
        &owner,
        "wss://relay.example.invalid",
    );

    // Seat allowlist filters before any key lookup
    let filter = SeatFilter::parse("Allowed");
    let filtered = filter_seats(vec![seat1.clone(), seat2.clone()], &filter);
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].name, "Allowed");

    // External credential helper script returning hex key from env-matched pubkey
    let script = dir.path().join("key-helper.sh");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\nif [ \"$BUZZ_SEAT_PUBKEY\" = \"{}\" ]; then printf '%s' '{}'; fi\n",
            s1.public_key().to_hex(),
            s1.secret_key().to_secret_hex()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();

    let provider = CommandKeyProvider::new(script.to_string_lossy().into_owned());
    let loaded = provider.load_seat_keys(&filtered).await.expect("load keys");
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[&seat1.pubkey].public_key(), s1.public_key());

    // StaticKeyProvider rejects mismatched key
    let bad = StaticKeyProvider::new(HashMap::from([(seat1.pubkey.clone(), s2.clone())]));
    assert!(bad.load_seat_keys(&filtered).await.is_err());
}

#[test]
fn e2e_cli_binary_help_and_dry_run_do_not_panic() {
    let bin = env!("CARGO_BIN_EXE_buzz-seat-telemetry");
    let help = Command::new(bin)
        .arg("--help")
        .output()
        .expect("run --help");
    assert!(help.status.success(), "--help must exit 0");
    let stdout = String::from_utf8_lossy(&help.stdout);
    assert!(stdout.contains("buzz-seat-telemetry"));
    assert!(stdout.contains("dry-run"));

    // Run dry-run 1 against an empty synthetic app dir using a dummy key helper
    let dir = tempfile::tempdir().unwrap();
    let app_dir = dir.path().join("app");
    std::fs::create_dir_all(&app_dir).unwrap();
    std::fs::write(app_dir.join("identities.json"), "[]").unwrap();

    let out = Command::new(bin)
        .args(["dry-run", "1"])
        .env("BUZZ_APP_DATA_DIR", &app_dir)
        .env("BUZZ_TELEMETRY_STATE_DIR", dir.path().join("state"))
        .env("BUZZ_CLAUDE_PROJECTS_DIR", dir.path().join("claude"))
        .env("BUZZ_CODEX_SESSIONS_DIR", dir.path().join("codex"))
        .env("BUZZ_GOOSE_DB", dir.path().join("goose.db"))
        .env("BUZZ_TELEMETRY_KEY_CMD", "true")
        .output()
        .expect("run dry-run");
    assert!(
        out.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn e2e_agy_transcript_replaces_the_goose_done_stub_for_gemini_cli_seats_only() {
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    std::fs::create_dir_all(paths.goose_db.parent().unwrap()).unwrap();
    let owner = Keys::generate();
    let (neon, gamma) = (Keys::generate(), Keys::generate());
    let (neon_hex, gamma_hex) = (neon.public_key().to_hex(), gamma.public_key().to_hex());
    let seats = vec![
        make_seat(
            "Neon",
            "buzz.goose/goose",
            &neon,
            &owner,
            "ws://127.0.0.1:9",
        ),
        make_seat(
            "Gamma",
            "buzz.goose/goose",
            &gamma,
            &owner,
            "ws://127.0.0.1:9",
        ),
    ];
    let mut keys = HashMap::new();
    keys.insert(neon_hex.clone(), neon.clone());
    keys.insert(gamma_hex.clone(), gamma.clone());
    let db = rusqlite::Connection::open(&paths.goose_db).unwrap();
    db.execute_batch(
        "CREATE TABLE sessions (id TEXT, provider_name TEXT);
         CREATE TABLE session_tags (session_id TEXT, key TEXT, value TEXT);
         CREATE TABLE messages (id INTEGER PRIMARY KEY, session_id TEXT, role TEXT, content_json TEXT, created_timestamp INTEGER);",
    )
    .unwrap();
    for (sid, seat, provider) in [
        ("gs-neon", &neon_hex, "gemini-cli"),
        ("gs-gamma", &gamma_hex, "openai"),
    ] {
        db.execute(
            "INSERT INTO sessions VALUES (?1, ?2)",
            rusqlite::params![sid, provider],
        )
        .unwrap();
        db.execute(
            "INSERT INTO session_tags VALUES (?1, 'buzz.agent', ?2)",
            rusqlite::params![sid, seat],
        )
        .unwrap();
    }
    // An older conversation exists before start: it is not replayed.
    let logs = |conv: &str| paths.agy_brain.join(conv).join(".system_generated/logs");
    std::fs::create_dir_all(logs("old")).unwrap();
    std::fs::write(logs("old").join("transcript.jsonl"), "{\"step_index\":0,\"type\":\"USER_INPUT\",\"created_at\":\"2026-12-01T00:00:00Z\",\"content\":\"x\"}\n").unwrap();

    let mut bridge =
        Bridge::from_parts_with_config(paths.clone(), seats, keys, fast_config()).unwrap();
    bridge.prime().unwrap();

    let now = chrono::Utc::now();
    let ts = |s: i64| {
        (now + chrono::Duration::seconds(s)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    };
    let ch = "11111111-1111-4111-8111-111111111111";
    let prompt = |seat: &str| {
        format!("<USER_REQUEST>\n<context>\nScope: thread\nChannel: c (#{ch})\nThread root: {}\nAgent: {seat}\n</context>\n\n<mention>\nm\n</mention>\n</USER_REQUEST>", "c".repeat(64))
    };
    let user = |seat: &str| json!({"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE", "created_at": ts(0), "content": prompt(seat), "truncated_fields": ["content"]});
    let planner = json!({"step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE", "created_at": ts(1), "model": "gemini-4-neon-high", "input_tokens": 10, "output_tokens": 2, "tool_calls": [{"name": "run_command", "args": {"CommandLine": "\"ls\""}}]});
    let write = |conv: &str, rows: &[Value], full_rows: &[Value]| {
        std::fs::create_dir_all(logs(conv)).unwrap();
        let body = |rs: &[Value]| rs.iter().map(|r| format!("{r}\n")).collect::<String>();
        std::fs::write(logs(conv).join("transcript.jsonl"), body(rows)).unwrap();
        std::fs::write(logs(conv).join("transcript_full.jsonl"), body(full_rows)).unwrap();
    };
    // transcript.jsonl has the context cut; transcript_full.jsonl has it whole.
    let mut cut = user(&neon_hex);
    cut["content"] = json!("<USER_REQUEST>\nYou are goose");
    write(
        "conv-neon",
        &[cut, planner.clone()],
        &[user(&neon_hex), planner.clone()],
    );
    // Antigravity conversations of other seats or of nobody are never attributed.
    write(
        "conv-gamma",
        &[user(&gamma_hex), planner.clone()],
        &[user(&gamma_hex), planner.clone()],
    );
    write(
        "conv-none",
        &[
            json!({"step_index": 0, "type": "USER_INPUT", "created_at": ts(0), "content": "ls please"}),
            planner.clone(),
        ],
        &[],
    );

    for (sid, text) in [("gs-neon", "hi"), ("gs-gamma", "hi")] {
        for (role, body) in [("user", text), ("assistant", "Done.")] {
            db.execute(
                "INSERT INTO messages (session_id, role, content_json, created_timestamp) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![sid, role, json!([{"type": "text", "text": body}]).to_string(), now.timestamp()],
            )
            .unwrap();
        }
    }

    let items = bridge.poll();
    let of = |seat: &str| -> Vec<(String, String)> {
        items
            .iter()
            .filter(|i| i.seat == seat)
            .map(|i| {
                (
                    i.env.kind.clone(),
                    i.env.turn_id.clone().unwrap_or_default(),
                )
            })
            .collect()
    };
    let neon_items = of(&neon_hex);
    assert_eq!(
        neon_items,
        [
            ("turn_started".to_string(), "conv-neon:0".to_string()),
            ("acp_read".to_string(), "conv-neon:0".to_string())
        ],
        "Neon: agy turn only, no Goose stub"
    );
    let neon_start = items.iter().find(|i| i.seat == neon_hex).unwrap();
    assert_eq!(neon_start.env.channel_id.as_deref(), Some(ch));
    let gamma_kinds: Vec<String> = of(&gamma_hex).into_iter().map(|(k, _)| k).collect();
    assert_eq!(
        gamma_kinds,
        ["turn_started", "turn_completed"],
        "Gamma keeps its Goose turn"
    );
    assert_eq!(items.len(), 4);

    // The run finishes: same turn closes with real tools and work time.
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(logs("conv-neon").join("transcript.jsonl"))
        .unwrap();
    use std::io::Write;
    writeln!(f, "{}", json!({"step_index": 2, "source": "MODEL", "type": "GENERIC", "status": "DONE", "created_at": ts(3), "content": "a b"})).unwrap();
    writeln!(f, "{}", json!({"step_index": 3, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE", "created_at": ts(7), "content": "Listed it."})).unwrap();
    let items = bridge.poll();
    let kinds: Vec<&str> = items.iter().map(|i| i.env.kind.as_str()).collect();
    assert_eq!(kinds, ["acp_read", "turn_completed"]);
    let dash = &items[1].env.payload["dash"];
    assert_eq!(dash["tools"], 1);
    assert_eq!(dash["workMs"], 7_000);
    assert_eq!(items[1].env.turn_id.as_deref(), Some("conv-neon:0"));

    // A killed run: rows stop, agy's summaries db says it is no longer RUNNING.
    write(
        "conv-killed",
        &[user(&neon_hex), planner.clone()],
        &[user(&neon_hex), planner.clone()],
    );
    let sums = rusqlite::Connection::open(
        paths
            .agy_brain
            .parent()
            .unwrap()
            .join("conversation_summaries.db"),
    )
    .unwrap();
    sums.execute_batch(
        "CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, status TEXT, killed NUMERIC);
         INSERT INTO conversation_summaries VALUES ('conv-killed', 'CASCADE_RUN_STATUS_RUNNING', 0);",
    )
    .unwrap();
    let kinds: Vec<String> = bridge.poll().into_iter().map(|i| i.env.kind).collect();
    assert_eq!(kinds, ["turn_started", "acp_read"]);
    // Still RUNNING: the turn stays open.
    assert!(bridge.poll().is_empty());
    sums.execute(
        "UPDATE conversation_summaries SET status = 'CASCADE_RUN_STATUS_IDLE', killed = 1",
        [],
    )
    .unwrap();
    // Not RUNNING any more: closed as failed once the grace for late rows passes.
    assert!(bridge.poll().is_empty());
    std::thread::sleep(Duration::from_millis(5_200));
    let items = bridge.poll();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].env.kind, "turn_error");
    assert_eq!(items[0].env.turn_id.as_deref(), Some("conv-killed:0"));
    assert_eq!(items[0].env.payload["dash"]["result"], "fail");
    assert_eq!(items[0].env.payload["error"], "agy run was killed");
    assert!(bridge.poll().is_empty());
}

#[test]
fn e2e_goose_final_send_closes_turn_across_all_edge_cases() {
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    std::fs::create_dir_all(paths.goose_db.parent().unwrap()).unwrap();
    let owner = Keys::generate();
    let glm = Keys::generate();
    let glm_hex = glm.public_key().to_hex();
    let seats = vec![make_seat(
        "GLM",
        "buzz.goose/goose",
        &glm,
        &owner,
        "ws://127.0.0.1:9",
    )];
    let mut keys = HashMap::new();
    keys.insert(glm_hex.clone(), glm.clone());

    let db = rusqlite::Connection::open(&paths.goose_db).unwrap();
    db.execute_batch(
        "CREATE TABLE sessions (id TEXT, provider_name TEXT);
         CREATE TABLE session_tags (session_id TEXT, key TEXT, value TEXT);
         CREATE TABLE messages (id INTEGER PRIMARY KEY, session_id TEXT, role TEXT, content_json TEXT, created_timestamp INTEGER);",
    )
    .unwrap();
    let ch = "8e437856-2a70-4d55-aa91-5baef8f295b1";
    let root = "4".repeat(64);
    for sid in [
        "s-final-eof",
        "s-final-continues",
        "s-final-post-tool-eof",
        "s-final-failed",
        "s-final-next-user",
        "s-nonfinal",
    ] {
        db.execute(
            "INSERT INTO sessions VALUES (?1, 'openai')",
            rusqlite::params![sid],
        )
        .unwrap();
        db.execute(
            "INSERT INTO session_tags VALUES (?1, 'buzz.agent', ?2)",
            rusqlite::params![sid, &glm_hex],
        )
        .unwrap();
        db.execute(
            "INSERT INTO session_tags VALUES (?1, 'buzz.conversation', ?2)",
            rusqlite::params![sid, format!("{ch}/{root}")],
        )
        .unwrap();
    }

    let mut bridge =
        Bridge::from_parts_with_config(paths.clone(), seats, keys, fast_config()).unwrap();
    bridge.prime().unwrap();

    let insert = |sid: &str, role: &str, ts: i64, body: Value| {
        db.execute(
            "INSERT INTO messages (session_id, role, content_json, created_timestamp) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![sid, role, body.to_string(), ts],
        )
        .unwrap();
    };
    let prompt = format!(
        "<context>\nScope: thread\nSession scope: thread\nChannel: local-operations (#{ch})\nThread root: {root}\nAgent: {glm_hex}\n</context>\n<mention>\nhi\n</mention>"
    );
    let send_req = |id: &str, tool: &str, final_val: Option<bool>| {
        let mut args = json!({"audience": "agents", "text": "GLM_GREEN_OK"});
        if let Some(f) = final_val {
            args["final"] = json!(f);
        }
        json!([{"type": "toolRequest", "id": id, "toolCall": {"status": "success", "value": {"name": tool, "arguments": args}}}])
    };
    let tool_ok = |id: &str| json!([{"type": "toolResponse", "id": id, "toolResult": {"status": "success", "value": {"content": [{"type": "text", "text": "sent deadbeef"}]}}}]);
    let tool_err = |id: &str| json!([{"type": "toolResponse", "id": id, "toolResult": {"status": "success", "value": {"isError": true, "content": [{"type": "text", "text": "Give text or path."}]}}}]);

    // 1. Exact GLM shape: buzz__send(final: true) succeeds, Buzz cancels follow-up, no trailing assistant row.
    let t0 = 1_796_268_073_i64;
    insert(
        "s-final-eof",
        "user",
        t0,
        json!([{"type": "text", "text": &prompt}]),
    );
    insert(
        "s-final-eof",
        "user",
        t0 + 1,
        json!([{"type": "text", "text": "<turn-context>now</turn-context>"}]),
    );
    insert(
        "s-final-eof",
        "assistant",
        t0 + 52,
        send_req("c1", "buzz__send", Some(true)),
    );
    insert("s-final-eof", "user", t0 + 52, json!([]));
    insert("s-final-eof", "user", t0 + 52, tool_ok("c1"));

    let items = bridge.poll();
    let kinds: Vec<&str> = items.iter().map(|i| i.env.kind.as_str()).collect();
    assert_eq!(kinds, ["turn_started", "acp_read", "acp_read"]);
    // Still inside grace: must not close early.
    assert!(bridge.poll().is_empty());
    std::thread::sleep(Duration::from_millis(300));
    let items = bridge.poll();
    assert_eq!(items.len(), 1, "expected turn_completed after grace");
    assert_eq!(items[0].env.kind, "turn_completed");
    assert_eq!(items[0].env.turn_id.as_deref(), Some("s-final-eof:1"));
    assert_eq!(items[0].env.timestamp, "2026-12-03T03:22:05.000Z");
    let dash = &items[0].env.payload["dash"];
    assert_eq!(dash["result"], "ok");
    assert_eq!(dash["posts"], 1);
    assert_eq!(dash["tools"], 1);
    assert_eq!(dash["workMs"], 52_000);
    // Emitted once only.
    assert!(bridge.poll().is_empty());

    // 2. Grok shape: buzz__send(final: true) succeeds, then assistant keeps working before grace expires.
    let t1 = 1_796_268_200_i64;
    insert(
        "s-final-continues",
        "user",
        t1,
        json!([{"type": "text", "text": &prompt}]),
    );
    insert(
        "s-final-continues",
        "assistant",
        t1 + 5,
        send_req("c2", "buzz__send", Some(true)),
    );
    insert("s-final-continues", "user", t1 + 5, tool_ok("c2"));
    let items = bridge.poll();
    let turn_id = items[0].env.turn_id.clone().unwrap();
    assert_eq!(items.len(), 3);
    // Before grace expires, agent does readback + writes closing assistant text.
    insert(
        "s-final-continues",
        "assistant",
        t1 + 7,
        json!([{"type": "toolRequest", "id": "c2b", "toolCall": {"status": "success", "value": {"name": "buzz__read", "arguments": {}}}}]),
    );
    insert("s-final-continues", "user", t1 + 8, tool_ok("c2b"));
    insert(
        "s-final-continues",
        "assistant",
        t1 + 10,
        json!([{"type": "text", "text": "Verified."}]),
    );
    let items = bridge.poll();
    let kinds: Vec<&str> = items.iter().map(|i| i.env.kind.as_str()).collect();
    assert_eq!(kinds, ["acp_read", "acp_read", "turn_completed"]);
    assert!(items
        .iter()
        .all(|i| i.env.turn_id.as_deref() == Some(turn_id.as_str())));
    assert_eq!(items[2].env.payload["dash"]["tools"], 2);
    assert_eq!(items[2].env.payload["dash"]["posts"], 1);
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        bridge.poll().is_empty(),
        "must not emit a second turn_completed"
    );

    // 3. Failed send(final: true) must NOT close the turn; retry closes the same turn.
    let t2 = 1_796_268_300_i64;
    insert(
        "s-final-failed",
        "user",
        t2,
        json!([{"type": "text", "text": &prompt}]),
    );
    insert(
        "s-final-failed",
        "assistant",
        t2 + 2,
        send_req("c3a", "buzz__send", Some(true)),
    );
    insert("s-final-failed", "user", t2 + 2, tool_err("c3a"));
    let items = bridge.poll();
    let failed_turn = items[0].env.turn_id.clone().unwrap();
    assert_eq!(items.len(), 3);
    std::thread::sleep(Duration::from_millis(300));
    assert!(bridge.poll().is_empty(), "failed final send must stay open");
    insert(
        "s-final-failed",
        "assistant",
        t2 + 6,
        send_req("c3b", "buzz__send", Some(true)),
    );
    insert("s-final-failed", "user", t2 + 6, tool_ok("c3b"));
    assert_eq!(bridge.poll().len(), 2);
    std::thread::sleep(Duration::from_millis(300));
    let items = bridge.poll();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].env.kind, "turn_completed");
    assert_eq!(items[0].env.turn_id.as_deref(), Some(failed_turn.as_str()));
    assert_eq!(items[0].env.payload["dash"]["result"], "ok");

    // 4. Next user prompt arrives before grace expires (also covers reply_in_subthread).
    let t3 = 1_796_268_400_i64;
    insert(
        "s-final-next-user",
        "user",
        t3,
        json!([{"type": "text", "text": &prompt}]),
    );
    insert(
        "s-final-next-user",
        "assistant",
        t3 + 4,
        send_req("c4", "buzz__reply_in_subthread", Some(true)),
    );
    insert("s-final-next-user", "user", t3 + 4, tool_ok("c4"));
    let items = bridge.poll();
    let turn1 = items[0].env.turn_id.clone().unwrap();
    assert_eq!(items.len(), 3);
    insert(
        "s-final-next-user",
        "user",
        t3 + 5,
        json!([{"type": "text", "text": &prompt}]),
    );
    let items = bridge.poll();
    let kinds: Vec<&str> = items.iter().map(|i| i.env.kind.as_str()).collect();
    assert_eq!(kinds, ["turn_completed", "turn_started"]);
    assert_eq!(items[0].env.turn_id.as_deref(), Some(turn1.as_str()));
    assert_eq!(items[0].env.payload["dash"]["posts"], 1);
    assert_ne!(items[1].env.turn_id.as_deref(), Some(turn1.as_str()));

    // 5. Non-final send(final: false) must NOT auto-close after grace.
    let t4 = 1_796_268_500_i64;
    insert(
        "s-nonfinal",
        "user",
        t4,
        json!([{"type": "text", "text": &prompt}]),
    );
    insert(
        "s-nonfinal",
        "assistant",
        t4 + 3,
        send_req("c5", "buzz__send", Some(false)),
    );
    insert("s-nonfinal", "user", t4 + 3, tool_ok("c5"));
    assert_eq!(bridge.poll().len(), 3);
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        bridge.poll().is_empty(),
        "non-final send must not close turn"
    );

    // 6. Real crashout shape: send(final: true) succeeds -> follow-up assistant
    // toolRequest (readback/mem) -> toolResponse -> EOF with no closing text.
    let t5 = 1_796_268_600_i64;
    insert(
        "s-final-post-tool-eof",
        "user",
        t5,
        json!([{"type": "text", "text": &prompt}]),
    );
    insert(
        "s-final-post-tool-eof",
        "assistant",
        t5 + 5,
        send_req("c6a", "buzz__send", Some(true)),
    );
    insert("s-final-post-tool-eof", "user", t5 + 5, tool_ok("c6a"));
    let items = bridge.poll();
    let post_tool_turn = items[0].env.turn_id.clone().unwrap();
    assert_eq!(items.len(), 3);
    insert(
        "s-final-post-tool-eof",
        "assistant",
        t5 + 8,
        json!([
            {"type": "thinking", "thinking": "recording memory"},
            {"type": "toolRequest", "id": "c6b", "toolCall": {"status": "success", "value": {"name": "buzz__mem_set", "arguments": {}}}}
        ]),
    );
    insert("s-final-post-tool-eof", "user", t5 + 9, tool_ok("c6b"));
    let items = bridge.poll();
    let kinds: Vec<&str> = items.iter().map(|i| i.env.kind.as_str()).collect();
    assert_eq!(kinds, ["acp_read", "acp_read"]);
    assert!(items
        .iter()
        .all(|i| i.env.turn_id.as_deref() == Some(post_tool_turn.as_str())));
    assert!(bridge.poll().is_empty());
    std::thread::sleep(Duration::from_millis(300));
    let items = bridge.poll();
    assert_eq!(
        items.len(),
        1,
        "expected turn_completed after post-final toolResponse EOF"
    );
    assert_eq!(items[0].env.kind, "turn_completed");
    assert_eq!(
        items[0].env.turn_id.as_deref(),
        Some(post_tool_turn.as_str())
    );
    assert_eq!(items[0].env.timestamp, "2026-12-03T03:30:09.000Z");
    let dash = &items[0].env.payload["dash"];
    assert_eq!(dash["result"], "ok");
    assert_eq!(dash["posts"], 1);
    assert_eq!(dash["tools"], 2);
    assert_eq!(dash["workMs"], 9_000);
    assert!(bridge.poll().is_empty());
}

#[test]
fn e2e_antigravity_acp_seat_reads_agy_transcripts_without_a_goose_db() {
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    assert!(!paths.goose_db.exists());
    let owner = Keys::generate();
    let (neon, gamma) = (Keys::generate(), Keys::generate());
    let (neon_hex, gamma_hex) = (neon.public_key().to_hex(), gamma.public_key().to_hex());
    let seats = vec![
        make_seat(
            "Neon",
            "kvncrw.antigravity-acp/antigravity-acp",
            &neon,
            &owner,
            "ws://127.0.0.1:9",
        ),
        make_seat(
            "Gamma",
            "buzz.goose/goose",
            &gamma,
            &owner,
            "ws://127.0.0.1:9",
        ),
    ];
    let mut keys = HashMap::new();
    keys.insert(neon_hex.clone(), neon.clone());
    keys.insert(gamma_hex.clone(), gamma.clone());

    let mut bridge =
        Bridge::from_parts_with_config(paths.clone(), seats, keys, fast_config()).unwrap();
    bridge.prime().unwrap();

    let now = chrono::Utc::now();
    let ts = |s: i64| {
        (now + chrono::Duration::seconds(s)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    };
    let ch = "22222222-2222-4222-8222-222222222222";
    let user = |seat: &str| {
        let prompt = format!("<context>\nScope: thread\nChannel: c (#{ch})\nThread root: {}\nAgent: {seat}\n</context>\n\n<mention>\nm\n</mention>", "d".repeat(64));
        json!({"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE", "created_at": ts(0), "content": prompt})
    };
    let planner = json!({"step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE", "created_at": ts(1), "model": "gemini-4-neon-high", "input_tokens": 10, "output_tokens": 2, "tool_calls": [{"name": "run_command", "args": {"CommandLine": "\"ls\""}}]});
    let logs = |conv: &str| paths.agy_brain.join(conv).join(".system_generated/logs");
    for (conv, seat) in [("conv-acp", &neon_hex), ("conv-goose", &gamma_hex)] {
        std::fs::create_dir_all(logs(conv)).unwrap();
        let body = format!("{}\n{}\n", user(seat), planner);
        std::fs::write(logs(conv).join("transcript.jsonl"), &body).unwrap();
        std::fs::write(logs(conv).join("transcript_full.jsonl"), &body).unwrap();
    }

    let items = bridge.poll();
    let got: Vec<(String, String, String)> = items
        .iter()
        .map(|i| {
            (
                i.seat.clone(),
                i.env.kind.clone(),
                i.env.turn_id.clone().unwrap_or_default(),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            (neon_hex.clone(), "turn_started".into(), "conv-acp:0".into()),
            (neon_hex.clone(), "acp_read".into(), "conv-acp:0".into()),
        ],
        "ACP seat is attributed; a Goose seat with no gemini-cli session is not"
    );
    assert_eq!(items[0].env.channel_id.as_deref(), Some(ch));

    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(logs("conv-acp").join("transcript.jsonl"))
        .unwrap();
    use std::io::Write;
    writeln!(f, "{}", json!({"step_index": 2, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE", "created_at": ts(4), "content": "Listed it."})).unwrap();
    let items = bridge.poll();
    let kinds: Vec<&str> = items.iter().map(|i| i.env.kind.as_str()).collect();
    assert_eq!(kinds, ["turn_completed"]);
    assert_eq!(items[0].seat, neon_hex);
    assert_eq!(items[0].env.payload["dash"]["tools"], 1);
    assert_eq!(items[0].env.payload["dash"]["workMs"], 4_000);
}
