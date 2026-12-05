//! The bridge loop: tail harness transcripts, queue observer envelopes per seat,
//! publish rate-limited batched kind-24200 frames, and persist cursors strictly
//! behind relay ACKs.

use crate::dash::{self, build_http_client, Cache, Submitted, Summarizer, SummaryConfig};
use crate::frame::{build_frame, enforce_budget, seal, Envelope};
use crate::keys::KeyProvider;
use crate::seats::{filter_seats, load_seats, Harness, Seat, SeatFilter};
use crate::sources::{self, claude_routes, codex_routes, read_lines, Item, Route, TurnState};
use anyhow::{anyhow, Context, Result};
use buzz_ws_client::NostrWsConnection;
use nostr::{Keys, PublicKey};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// Minimum interval between published frames per seat (10 frames/min).
pub const MIN_GAP: Duration = Duration::from_secs(6);
/// Back-off after the relay refuses or fails a frame.
pub const BACKOFF: Duration = Duration::from_secs(30);
/// Close an idle seat WebSocket after this duration with no traffic.
pub const IDLE_CLOSE: Duration = Duration::from_secs(600);
/// Plaintext budget per frame, safely under the 65,535-byte observer cap.
pub const FRAME_BUDGET: usize = 60_000;
/// Per-seat in-memory queue cap; overflow drops the oldest and logs.
pub const QUEUE_CAP: usize = 2_000;
/// Idle seat heartbeat interval.
pub const HEARTBEAT_EVERY: Duration = Duration::from_secs(600);
/// Maximum idle session turn states retained in memory.
const MAX_TURN_STATES: usize = 2_048;
/// Evict idle turn states untouched for this long.
const TURN_STATE_IDLE_TTL: Duration = Duration::from_secs(3_600);
/// An open agy turn with no new transcript row for this long is closed failed.
const AGY_TURN_IDLE: Duration = Duration::from_secs(40 * 60);
/// A conversation agy reports as no longer running gets this long for its
/// last transcript rows to land before its open turn is closed as failed.
const AGY_END_GRACE: Duration = Duration::from_secs(5);
/// After a Goose `send`/`reply_in_subthread` with `final: true` succeeds, wait
/// this long for any follow-up rows (readback, memory writes) before closing
/// the turn as `turn_completed`.
const GOOSE_FINAL_GRACE: Duration = Duration::from_secs(20);
/// Maximum time shutdown waits for cursor persistence before exiting.
const SHUTDOWN_PERSIST_TIMEOUT: Duration = Duration::from_secs(30);

pub const SUMMARY_SOURCE: &str = "summary";
pub const HEARTBEAT_SOURCE: &str = "heartbeat";

#[derive(Clone)]
pub struct BridgeConfig {
    pub min_gap: Duration,
    pub backoff: Duration,
    pub idle_close: Duration,
    pub heartbeat_every: Duration,
    pub goose_final_grace: Duration,
    pub summary: Option<SummaryConfig>,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            min_gap: MIN_GAP,
            backoff: BACKOFF,
            idle_close: IDLE_CLOSE,
            heartbeat_every: HEARTBEAT_EVERY,
            goose_final_grace: GOOSE_FINAL_GRACE,
            summary: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Paths {
    pub identities: PathBuf,
    pub state_dir: PathBuf,
    pub claude_projects: PathBuf,
    pub codex_sessions: PathBuf,
    pub goose_db: PathBuf,
    pub agy_brain: PathBuf,
    pub cursors: PathBuf,
    pub summaries: PathBuf,
}

impl Paths {
    pub fn default_for(home: &Path) -> Self {
        let app_root = env_path("BUZZ_APP_DATA_DIR").unwrap_or_else(|| default_app_data_dir(home));
        let agents_dir = if app_root.join("identities.json").exists() {
            app_root
        } else {
            app_root.join("agents")
        };
        let state_root = env_path("BUZZ_TELEMETRY_STATE_DIR")
            .unwrap_or_else(|| home.join(".local/state/buzz-seat-telemetry"));
        Self {
            identities: agents_dir.join("identities.json"),
            state_dir: agents_dir.join("state"),
            claude_projects: env_path("BUZZ_CLAUDE_PROJECTS_DIR")
                .unwrap_or_else(|| home.join(".claude/projects")),
            codex_sessions: env_path("BUZZ_CODEX_SESSIONS_DIR")
                .unwrap_or_else(|| home.join(".local/share/buzz/codex-home/sessions")),
            goose_db: env_path("BUZZ_GOOSE_DB")
                .unwrap_or_else(|| home.join(".local/share/goose/sessions/sessions.db")),
            agy_brain: env_path("BUZZ_AGY_BRAIN_DIR")
                .unwrap_or_else(|| home.join(".gemini/antigravity-cli/brain")),
            cursors: state_root.join("cursors.json"),
            summaries: state_root.join("summaries.json"),
        }
    }
}

fn env_path(key: &str) -> Option<PathBuf> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn default_app_data_dir(home: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        home.join("Library/Application Support/xyz.block.buzz.desktop")
    }
    #[cfg(not(target_os = "macos"))]
    {
        home.join(".local/share/xyz.block.buzz.desktop")
    }
}

/// Cursor bookkeeping: a source's persisted cursor never advances past the start
/// of any item the relay has not yet acknowledged.
#[derive(Default)]
pub struct Cursors {
    pub read: HashMap<String, u64>,
    pending: HashMap<String, BTreeMap<u64, usize>>,
}

impl Cursors {
    pub fn load(path: &Path) -> Option<Self> {
        let text = std::fs::read_to_string(path).ok()?;
        let read: HashMap<String, u64> = serde_json::from_str(&text).ok()?;
        Some(Self {
            read,
            pending: HashMap::new(),
        })
    }

    pub fn hold(&mut self, source: &str, start: u64) {
        *self
            .pending
            .entry(source.into())
            .or_default()
            .entry(start)
            .or_default() += 1;
    }

    pub fn release(&mut self, source: &str, start: u64) {
        if let Some(m) = self.pending.get_mut(source) {
            if let Some(n) = m.get_mut(&start) {
                *n -= 1;
                if *n == 0 {
                    m.remove(&start);
                }
            }
            if m.is_empty() {
                self.pending.remove(source);
            }
        }
    }

    /// Drops file-backed cursors whose transcript file has been deleted and
    /// which have no in-flight holds.
    pub fn prune_missing(&mut self) {
        let pending = &self.pending;
        self.read.retain(|k, _| {
            if k == "goose" || pending.contains_key(k) {
                return true;
            }
            Path::new(k).exists()
        });
    }

    pub fn safe(&self) -> HashMap<String, u64> {
        self.read
            .iter()
            .map(|(k, v)| {
                let held = self.pending.get(k).and_then(|m| m.keys().next().copied());
                (k.clone(), held.map_or(*v, |h| h.min(*v)))
            })
            .collect()
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec(&self.safe())?;
        dash::write_private_atomic(path, &bytes)
    }
}

struct Queued {
    env: Envelope,
    source: String,
    start: u64,
}

struct SeatLane {
    seat: Seat,
    owner: PublicKey,
    queue: VecDeque<Queued>,
    conn: Option<NostrWsConnection>,
    next_send: Instant,
    last_activity: Instant,
    seq: u64,
    warned_at: Option<Instant>,
    reconnected: bool,
    last_frame: Instant,
}

impl SeatLane {
    fn warn(&mut self, msg: &str) {
        let now = Instant::now();
        if self
            .warned_at
            .is_none_or(|t| now.duration_since(t) > Duration::from_secs(60))
        {
            tracing::warn!(seat = %self.seat.name, "{msg}");
            self.warned_at = Some(now);
        }
    }
}

type Written = (dash::Job<Envelope>, Result<String>);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AgyEndAction {
    Wait,
    Finish,
    Abandon,
}

fn agy_end_action(st: &TurnState, ended_for: Duration, silent_for: Duration) -> AgyEndAction {
    if st.agy_last_error {
        return if silent_for > AGY_TURN_IDLE {
            AgyEndAction::Abandon
        } else {
            AgyEndAction::Wait
        };
    }
    if st.agy_last_planner && st.agy_pending.is_empty() {
        return AgyEndAction::Finish;
    }
    if !st.agy_pending.is_empty() || st.agy_last_tool_result {
        return if silent_for > AGY_TURN_IDLE {
            AgyEndAction::Abandon
        } else {
            AgyEndAction::Wait
        };
    }
    if ended_for >= AGY_END_GRACE {
        AgyEndAction::Abandon
    } else {
        AgyEndAction::Wait
    }
}

struct Summaries {
    config: Option<SummaryConfig>,
    client: reqwest::Client,
    calls: Summarizer<Envelope>,
    tx: mpsc::UnboundedSender<Written>,
    rx: mpsc::UnboundedReceiver<Written>,
}

pub struct Bridge {
    paths: Paths,
    config: BridgeConfig,
    start_unix: i64,
    keys: HashMap<String, Keys>,
    lanes: HashMap<String, SeatLane>,
    cursors: Cursors,
    first_run: bool,
    turns: HashMap<String, (TurnState, Instant)>,
    claude: HashMap<String, Route>,
    codex: HashMap<String, Route>,
    /// Goose seats whose provider is gemini-cli: their turns run inside agy.
    agy_seats: HashSet<String>,
    /// Route of each agy transcript's current turn; `None` = not a served seat.
    agy: HashMap<String, Option<Route>>,
    /// When an open agy turn's conversation was first seen not RUNNING.
    agy_idle: HashMap<String, Instant>,
    /// Open Goose sessions whose `final: true` send succeeded and are waiting
    /// out `goose_final_grace` before closing as `turn_completed`.
    goose_final: HashMap<String, (Route, Instant)>,
    routes_at: Option<Instant>,
    undurable: bool,
    save_warned_at: Option<Instant>,
    summary: Summaries,
}

impl Bridge {
    pub async fn new(
        paths: Paths,
        provider: &dyn KeyProvider,
        filter: &SeatFilter,
    ) -> Result<Self> {
        let raw_seats = load_seats(&paths.identities)?;
        let seats = filter_seats(raw_seats, filter);
        let seats: Vec<Seat> = seats
            .into_iter()
            .filter(|s| match s.auth_tag() {
                Ok(_) => true,
                Err(e) => {
                    tracing::warn!(seat = %s.name, "seat skipped: {e}");
                    false
                }
            })
            .collect();
        let keys = provider.load_seat_keys(&seats).await?;
        let config = BridgeConfig {
            summary: SummaryConfig::from_env().await,
            ..Default::default()
        };
        let bridge = Self::from_parts_with_config(paths, seats, keys, config)?;
        tracing::info!(
            summaries = bridge.summary.config.is_some(),
            "summarizer {}",
            if bridge.summary.config.is_some() {
                "enabled"
            } else {
                "disabled (set BUZZ_TELEMETRY_SUMMARY_URL + key to enable)"
            }
        );
        Ok(bridge)
    }

    pub fn from_parts(paths: Paths, seats: Vec<Seat>, keys: HashMap<String, Keys>) -> Result<Self> {
        Self::from_parts_with_config(paths, seats, keys, BridgeConfig::default())
    }

    pub fn from_parts_with_config(
        paths: Paths,
        seats: Vec<Seat>,
        keys: HashMap<String, Keys>,
        config: BridgeConfig,
    ) -> Result<Self> {
        let mut lanes = HashMap::new();
        for s in seats {
            if s.harness_kind().is_none() {
                continue;
            }
            if !keys.contains_key(&s.pubkey) {
                tracing::warn!(seat = %s.name, "no key loaded for seat; skipped");
                continue;
            }
            let owner =
                PublicKey::from_hex(&s.owner).map_err(|_| anyhow!("seat {}: bad owner", s.name))?;
            lanes.insert(
                s.pubkey.clone(),
                SeatLane {
                    seat: s,
                    owner,
                    queue: VecDeque::new(),
                    conn: None,
                    next_send: Instant::now(),
                    last_activity: Instant::now(),
                    seq: 0,
                    warned_at: None,
                    reconnected: false,
                    last_frame: Instant::now(),
                },
            );
        }
        let (cursors, first_run) = match Cursors::load(&paths.cursors) {
            Some(c) => (c, false),
            None => (Cursors::default(), true),
        };
        tracing::info!(seats = lanes.len(), first_run, "bridge ready");
        let (tx, rx) = mpsc::unbounded_channel();
        let summary_enabled = config.summary.is_some();
        let summary = Summaries {
            config: config.summary.clone(),
            client: build_http_client()?,
            calls: Summarizer::new(Cache::load(&paths.summaries), summary_enabled),
            tx,
            rx,
        };
        Ok(Self {
            paths,
            config,
            start_unix: chrono::Utc::now().timestamp(),
            keys,
            lanes,
            cursors,
            first_run,
            turns: HashMap::new(),
            claude: HashMap::new(),
            codex: HashMap::new(),
            agy_seats: HashSet::new(),
            agy: HashMap::new(),
            agy_idle: HashMap::new(),
            goose_final: HashMap::new(),
            routes_at: None,
            undurable: false,
            save_warned_at: None,
            summary,
        })
    }

    /// Directly enqueues a raw envelope for a seat (useful for tests).
    pub fn enqueue_raw(&mut self, seat: &str, source: &str, pos: u64, env: Envelope) {
        if let Some(lane) = self.lanes.get_mut(seat) {
            self.cursors.hold(source, pos);
            lane.last_activity = Instant::now();
            lane.queue.push_back(Queued {
                env,
                source: source.to_string(),
                start: pos,
            });
        }
    }

    /// Runs one poll -> summary -> heartbeat -> publish cycle.
    pub async fn step(&mut self) {
        let items = self.poll();
        self.enqueue(items);
        self.collect_summaries();
        self.heartbeats();
        if !self.undurable || self.persist() {
            self.publish().await;
        }
    }

    /// Cleanly disconnects all open seat WebSocket connections.
    pub async fn shutdown_connections(&mut self) {
        for lane in self.lanes.values_mut() {
            if let Some(c) = lane.conn.take() {
                let _ = tokio::time::timeout(Duration::from_secs(3), c.disconnect()).await;
            }
        }
    }

    pub fn persist(&mut self) -> bool {
        self.cursors.prune_missing();
        match self.cursors.save(&self.paths.cursors) {
            Ok(()) => {
                if self.undurable {
                    tracing::info!("cursors persisted; publishing resumes");
                }
                self.undurable = false;
                true
            }
            Err(e) => {
                let now = Instant::now();
                if self
                    .save_warned_at
                    .is_none_or(|t| now.duration_since(t) > Duration::from_secs(60))
                {
                    tracing::warn!("cursor save failed; publishing held until it succeeds: {e}");
                    self.save_warned_at = Some(now);
                }
                false
            }
        }
    }

    fn accepted(&mut self, seat: &str, take: usize) {
        if let Some(lane) = self.lanes.get_mut(seat) {
            for _ in 0..take {
                if let Some(q) = lane.queue.pop_front() {
                    self.cursors.release(&q.source, q.start);
                }
            }
        }
        self.undurable = true;
        self.persist();
    }

    pub async fn run(mut self) -> Result<()> {
        self.prime()?;
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut n: u64 = 0;

        #[cfg(unix)]
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

        loop {
            let shutdown = {
                #[cfg(unix)]
                {
                    tokio::select! {
                        _ = tick.tick() => false,
                        _ = term.recv() => true,
                        _ = tokio::signal::ctrl_c() => true,
                    }
                }
                #[cfg(not(unix))]
                {
                    tokio::select! {
                        _ = tick.tick() => false,
                        _ = tokio::signal::ctrl_c() => true,
                    }
                }
            };

            if shutdown {
                let deadline = Instant::now() + SHUTDOWN_PERSIST_TIMEOUT;
                while !self.persist() {
                    if Instant::now() >= deadline {
                        tracing::error!(
                            "shutdown timed out persisting cursors after {}s",
                            SHUTDOWN_PERSIST_TIMEOUT.as_secs()
                        );
                        break;
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                self.shutdown_connections().await;
                tracing::info!("stopping; cursors saved");
                return Ok(());
            }

            if n.is_multiple_of(2) {
                let items = self.poll();
                self.enqueue(items);
            }
            self.collect_summaries();
            if n.is_multiple_of(5) {
                self.heartbeats();
            }
            if !self.undurable || self.persist() {
                self.publish().await;
            }
            if n.is_multiple_of(5) {
                self.persist();
            }
            if n.is_multiple_of(60) {
                self.evict_idle_turns();
            }
            n += 1;
        }
    }

    /// Tails for `secs` and prints parsed envelopes without publishing or
    /// modifying cursors on disk.
    pub async fn dry_run(mut self, secs: u64) -> Result<()> {
        self.cursors = Cursors::default();
        self.prime()?;
        let until = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < until {
            let remaining = until.saturating_duration_since(Instant::now());
            tokio::time::sleep(remaining.min(Duration::from_secs(2))).await;
            for it in self.poll() {
                let name = self
                    .lanes
                    .get(&it.seat)
                    .map_or("?", |l| l.seat.name.as_str());
                let tool = it.env.payload["params"]["update"]["title"]
                    .as_str()
                    .unwrap_or("");
                let ch = it
                    .env
                    .channel_id
                    .as_deref()
                    .map(|c| short_prefix(c, 8))
                    .unwrap_or_else(|| "-".into());
                println!(
                    "{} {:8} {:15} turn={} ch={} {}{}",
                    it.env.timestamp,
                    name,
                    it.env.kind,
                    it.env.turn_id.as_deref().unwrap_or("-"),
                    ch,
                    tool,
                    it.env
                        .payload
                        .get("dash")
                        .map_or(String::new(), |d| format!(" dash={d}"))
                );
            }
        }
        Ok(())
    }

    /// No backfill on first run: existing transcript files start at EOF.
    pub fn prime(&mut self) -> Result<()> {
        for p in sources::transcripts(&self.paths.claude_projects, 1)
            .into_iter()
            .chain(sources::transcripts(&self.paths.codex_sessions, 4))
            .chain(agy_transcripts(&self.paths.agy_brain))
        {
            let key = p.display().to_string();
            self.cursors
                .read
                .entry(key)
                .or_insert_with(|| std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0));
        }
        if !self.cursors.read.contains_key("goose") {
            let max = goose_max_id(&self.paths.goose_db).unwrap_or(0);
            self.cursors.read.insert("goose".into(), max);
        }
        Ok(())
    }

    fn evict_idle_turns(&mut self) {
        let now = Instant::now();
        self.turns.retain(|_, (st, touched)| {
            st.turn.is_some() || now.duration_since(*touched) < TURN_STATE_IDLE_TTL
        });
        if self.turns.len() > MAX_TURN_STATES {
            let mut entries: Vec<(String, Instant)> = self
                .turns
                .iter()
                .filter(|(_, (st, _))| st.turn.is_none())
                .map(|(k, (_, t))| (k.clone(), *t))
                .collect();
            entries.sort_by_key(|(_, t)| *t);
            let drop_n = self.turns.len().saturating_sub(MAX_TURN_STATES);
            for (k, _) in entries.into_iter().take(drop_n) {
                self.turns.remove(&k);
            }
        }
    }

    fn refresh_routes(&mut self) {
        if self
            .routes_at
            .is_none_or(|t| t.elapsed() > Duration::from_secs(15))
        {
            self.claude = claude_routes(&self.paths.state_dir);
            self.codex = codex_routes(&self.paths.state_dir);
            let kind = |s: &String| self.lanes.get(s).and_then(|l| l.seat.harness_kind());
            // Native ACP seats need no Goose db; gemini-cli Goose seats come from it.
            let mut agy: HashSet<String> = self
                .lanes
                .keys()
                .filter(|s| kind(s) == Some(Harness::Antigravity))
                .map(|s| s.to_ascii_lowercase())
                .collect();
            match gemini_cli_seats(&self.paths.goose_db) {
                Ok(seats) => agy.extend(
                    seats
                        .into_iter()
                        .filter(|s| kind(s) == Some(Harness::Goose)),
                ),
                Err(e) => {
                    tracing::debug!("goose providers: {e}");
                    // Keep the last known gemini-cli Goose seats.
                    agy.extend(
                        self.agy_seats
                            .iter()
                            .filter(|s| kind(s) == Some(Harness::Goose))
                            .cloned(),
                    );
                }
            }
            self.agy_seats = agy;
            self.routes_at = Some(Instant::now());
        }
    }

    pub fn poll(&mut self) -> Vec<Item> {
        self.poll_at(Instant::now())
    }

    fn poll_at(&mut self, now: Instant) -> Vec<Item> {
        self.refresh_routes();
        let mut out = Vec::new();
        for p in sources::transcripts(&self.paths.claude_projects, 1) {
            let Some(stem) = p.file_stem().map(|s| s.to_string_lossy().to_string()) else {
                continue;
            };
            let Some(route) = self.claude.get(&stem).cloned() else {
                continue;
            };
            self.tail_jsonl(&p, &stem, &route, true, &mut out);
        }
        for p in sources::transcripts(&self.paths.codex_sessions, 4) {
            let Some(stem) = p.file_stem().map(|s| s.to_string_lossy().to_string()) else {
                continue;
            };
            if stem.len() < 36 {
                continue;
            }
            let thread = stem[stem.len() - 36..].to_string();
            let Some(route) = self.codex.get(&thread).cloned() else {
                continue;
            };
            self.tail_jsonl(&p, &thread, &route, false, &mut out);
        }
        if !self.agy_seats.is_empty() {
            self.tail_agy_at(&mut out, now);
        }
        if let Err(e) = self.tail_goose(&mut out) {
            tracing::debug!("goose read: {e}");
        }
        self.flush_goose_finals(&mut out);
        out
    }

    fn tail_jsonl(
        &mut self,
        path: &Path,
        session: &str,
        route: &Route,
        claude: bool,
        out: &mut Vec<Item>,
    ) {
        let key = path.display().to_string();
        let pos = *self.cursors.read.entry(key.clone()).or_insert(0);
        let Ok(lines) = read_lines(path, pos) else {
            return;
        };
        if lines.is_empty() {
            return;
        }
        let mut start = pos;
        let now = Instant::now();
        let (st, touched) = self
            .turns
            .entry(key.clone())
            .or_insert_with(|| (TurnState::default(), now));
        *touched = now;
        for (line, end) in lines {
            if let Ok(rec) = serde_json::from_str::<Value>(&line) {
                let envs = if claude {
                    sources::parse_claude(&rec, session, route, st)
                } else {
                    sources::parse_codex(&rec, session, route, st)
                };
                for env in envs {
                    out.push(Item {
                        seat: route.seat.clone(),
                        source: key.clone(),
                        pos: start,
                        env,
                    });
                }
            }
            start = end;
        }
        self.cursors.read.insert(key, start);
    }

    fn tail_goose(&mut self, out: &mut Vec<Item>) -> Result<()> {
        if !self.paths.goose_db.exists() {
            return Ok(());
        }
        let cursor = *self.cursors.read.get("goose").unwrap_or(&0);
        let uri = format!("file:{}?mode=ro", self.paths.goose_db.display());
        let db = rusqlite::Connection::open_with_flags(
            uri,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
        )
        .context("open goose db")?;
        let _ = db.busy_timeout(Duration::from_millis(500));

        // Fetch new messages first; skip querying session_tags when nothing arrived.
        let mut rows_vec: Vec<(i64, String, String, String, i64)> = Vec::new();
        {
            let mut q = db.prepare(
                "SELECT id, session_id, role, content_json, created_timestamp FROM messages WHERE id > ?1 ORDER BY id LIMIT 500",
            )?;
            let rows = q.query_map([cursor as i64], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })?;
            for row in rows.flatten() {
                rows_vec.push(row);
            }
        }
        if rows_vec.is_empty() {
            return Ok(());
        }

        let sids: HashSet<&str> = rows_vec.iter().map(|r| r.1.as_str()).collect();
        let mut tags = HashMap::<String, (Option<String>, Option<String>)>::new();
        {
            let mut q = db.prepare(
                "SELECT key, value FROM session_tags WHERE session_id = ?1 AND key IN ('buzz.agent','buzz.conversation')",
            )?;
            for sid in sids {
                let rows = q.query_map([sid], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })?;
                for (k, v) in rows.flatten() {
                    let e = tags.entry(sid.to_string()).or_default();
                    if k == "buzz.agent" {
                        e.0 = Some(v);
                    } else {
                        e.1 = Some(v);
                    }
                }
            }
        }

        let now = Instant::now();
        let mut last = cursor;
        for (id, sid, role, content, created) in rows_vec {
            if id > 0 {
                last = (id as u64).max(last);
            }
            let Some((Some(seat), conv)) = tags.get(&sid).cloned() else {
                continue;
            };
            // agy transcripts carry this seat's turns; Goose keeps only the
            // prompt and a "Done." stub. A Goose error row still reports a run
            // that failed before agy could start.
            if self.agy_seats.contains(&seat)
                && !(role == "assistant" && content.contains("\"error\""))
            {
                continue;
            }
            let (channel, thread_root) = conv
                .as_deref()
                .map(sources::split_conversation)
                .unwrap_or((None, None));
            let route = Route {
                seat: seat.clone(),
                channel,
                thread_root,
            };
            let Ok(content) = serde_json::from_str::<Value>(&content) else {
                continue;
            };
            let (st, touched) = self
                .turns
                .entry(format!("goose:{sid}"))
                .or_insert_with(|| (TurnState::default(), now));
            *touched = now;
            let hold_pos = (id.max(0) as u64).saturating_sub(1);
            for env in sources::parse_goose(id, &role, created, &content, &sid, &route, st) {
                out.push(Item {
                    seat: seat.clone(),
                    source: "goose".into(),
                    pos: hold_pos,
                    env,
                });
            }
            if st.turn.is_some() && st.goose_final_at.is_some() {
                self.goose_final.insert(sid, (route, now));
            } else {
                self.goose_final.remove(&sid);
            }
        }
        self.cursors.read.insert("goose".into(), last);
        Ok(())
    }

    fn flush_goose_finals(&mut self, out: &mut Vec<Item>) {
        let now = Instant::now();
        let ready: Vec<String> = self
            .goose_final
            .iter()
            .filter(|(_, (_, since))| now.duration_since(*since) >= self.config.goose_final_grace)
            .map(|(sid, _)| sid.clone())
            .collect();
        let pos = *self.cursors.read.get("goose").unwrap_or(&0);
        for sid in ready {
            let Some((route, _)) = self.goose_final.remove(&sid) else {
                continue;
            };
            let key = format!("goose:{sid}");
            let Some((st, touched)) = self.turns.get_mut(&key) else {
                continue;
            };
            if let Some(env) = sources::close_goose_final(&sid, &route, st) {
                *touched = now;
                out.push(Item {
                    seat: route.seat.clone(),
                    source: "goose".into(),
                    pos,
                    env,
                });
            }
        }
    }

    /// Tails Antigravity CLI transcripts for gemini-cli Goose seats.
    fn tail_agy_at(&mut self, out: &mut Vec<Item>, now: Instant) {
        let files = agy_transcripts(&self.paths.agy_brain);
        let live: HashSet<String> = files.iter().map(|p| p.display().to_string()).collect();
        self.agy.retain(|k, _| live.contains(k));
        for p in files {
            let key = p.display().to_string();
            let Some(conv) = p
                .ancestors()
                .nth(3)
                .and_then(|d| d.file_name())
                .map(|s| s.to_string_lossy().to_string())
            else {
                continue;
            };
            let pos = *self.cursors.read.entry(key.clone()).or_insert(0);
            let Ok(lines) = read_lines(&p, pos) else {
                continue;
            };
            let full = p.with_file_name("transcript_full.jsonl");
            let mut start = pos;
            for (line, end) in lines {
                let Ok(row) = serde_json::from_str::<Value>(&line) else {
                    start = end;
                    continue;
                };
                let step = row["step_index"].as_u64();
                let user_input = row["type"] == "USER_INPUT";
                let mut prompt = None;
                if user_input || !self.agy.contains_key(&key) {
                    // Routing needs the untruncated prompt: transcript.jsonl
                    // cuts long fields, often before the <context> block.
                    let text = agy_user_input(&full, step, user_input).or_else(|| {
                        row["content"]
                            .as_str()
                            .map(str::to_string)
                            .filter(|_| user_input)
                    });
                    let route = text
                        .as_deref()
                        .and_then(sources::agy_user_route)
                        .filter(|r| self.agy_seats.contains(&r.seat));
                    if user_input || route.is_some() {
                        self.agy.insert(key.clone(), route);
                    }
                    prompt = text;
                }
                let Some(Some(route)) = self.agy.get(&key).cloned() else {
                    start = end;
                    continue;
                };
                let (st, touched) = self
                    .turns
                    .entry(key.clone())
                    .or_insert_with(|| (TurnState::default(), now));
                *touched = now;
                let prompt = prompt.as_deref().filter(|_| user_input);
                for env in sources::parse_agy(&row, &conv, &route, prompt, st) {
                    out.push(Item {
                        seat: route.seat.clone(),
                        source: key.clone(),
                        pos: start,
                        env,
                    });
                }
                start = end;
            }
            self.cursors.read.insert(key.clone(), start);
            // The transcript has no end record: a killed or crashed run just
            // stops writing. agy's conversation_summaries.db says whether the
            // conversation is still running; a run that is no longer RUNNING
            // with no final response ends as failed. A SIGKILLed agy leaves
            // RUNNING behind until the next agy start reconciles it, so a
            // silence backstop stays.
            let fresh = self.turns.get(&key).is_some_and(|(_, t)| *t == now);
            let open = self
                .turns
                .get(&key)
                .is_some_and(|(st, _)| st.turn.is_some());
            if !open || fresh {
                self.agy_idle.remove(&key);
                continue;
            }
            let ended_status = agy_run_status(&self.paths.agy_brain, &conv);
            let mut ended_action = AgyEndAction::Wait;
            let why = match ended_status.as_ref() {
                Some((status, killed)) if status != "CASCADE_RUN_STATUS_RUNNING" => {
                    let since = *self.agy_idle.entry(key.clone()).or_insert(now);
                    let silent_for = self
                        .turns
                        .get(&key)
                        .map_or(Duration::ZERO, |(_, touched)| now.duration_since(*touched));
                    ended_action = if *killed {
                        if now.duration_since(since) >= AGY_END_GRACE {
                            AgyEndAction::Abandon
                        } else {
                            AgyEndAction::Wait
                        }
                    } else {
                        self.turns.get(&key).map_or(AgyEndAction::Wait, |(st, _)| {
                            agy_end_action(st, now.duration_since(since), silent_for)
                        })
                    };
                    (ended_action != AgyEndAction::Wait).then_some(if *killed {
                        "agy run was killed"
                    } else {
                        "agy run ended without a final response"
                    })
                }
                _ => {
                    self.agy_idle.remove(&key);
                    self.turns
                        .get(&key)
                        .is_some_and(|(_, t)| now.duration_since(*t) > AGY_TURN_IDLE)
                        .then_some("agy run went silent")
                }
            };
            let (Some(why), Some((st, _)), Some(Some(route))) =
                (why, self.turns.get_mut(&key), self.agy.get(&key))
            else {
                continue;
            };
            // A dead run ended at its last write: the transcript's mtime, or
            // its last row's start if that is somehow later.
            let written = std::fs::metadata(&p)
                .and_then(|m| m.modified())
                .ok()
                .map(chrono::DateTime::<chrono::Utc>::from);
            let last = st
                .agy_last
                .as_deref()
                .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
                .map(|t| t.with_timezone(&chrono::Utc));
            let ended = written.max(last).unwrap_or_else(chrono::Utc::now);
            let ts = ended.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            let env = if ended_action == AgyEndAction::Finish {
                sources::agy_finish(&conv, route, st, &ts, why)
            } else {
                sources::agy_abandon(&conv, route, st, &ts, why)
            };
            if let Some(env) = env {
                out.push(Item {
                    seat: route.seat.clone(),
                    source: key.clone(),
                    pos: start,
                    env,
                });
            }
            self.agy_idle.remove(&key);
        }
    }

    pub fn enqueue(&mut self, items: Vec<Item>) {
        for it in items {
            if self.first_run {
                let at = chrono::DateTime::parse_from_rfc3339(&it.env.timestamp)
                    .map(|t| t.timestamp())
                    .unwrap_or(0);
                if at < self.start_unix - 5 {
                    continue;
                }
            }
            let Some(lane) = self.lanes.get_mut(&it.seat) else {
                continue;
            };
            if lane.queue.len() >= QUEUE_CAP {
                if let Some(old) = lane.queue.pop_front() {
                    self.cursors.release(&old.source, old.start);
                }
                lane.warn("queue full; dropped the oldest event");
            }
            let mut env = it.env;
            if let Some(job) = env.summarize.take() {
                let turn = env.turn_id.clone().unwrap_or_default();
                let now = chrono::Utc::now().timestamp();
                if let Submitted::Done(text) =
                    self.summary
                        .calls
                        .submit(&it.seat, &turn, env.clone(), job, now)
                {
                    env.payload["dash"]["summary"] = Value::String(text);
                }
            }
            self.cursors.hold(&it.source, it.pos);
            lane.last_activity = Instant::now();
            lane.queue.push_back(Queued {
                env,
                source: it.source,
                start: it.pos,
            });
        }
    }

    fn collect_summaries(&mut self) {
        let now = chrono::Utc::now().timestamp();
        while let Ok((job, reply)) = self.summary.rx.try_recv() {
            if let Err(e) = &reply {
                tracing::debug!("summary not written: {e}");
            }
            let at = Instant::now();
            if let Some(text) = self.summary.calls.finish(&job.key, reply, at, now) {
                if let Some(next) = with_summary(&job.end, &text) {
                    self.enqueue_follow_up(&job.seat, next);
                }
            }
        }
        let Some(cfg) = self.summary.config.clone() else {
            return;
        };
        if let Some(job) = self.summary.calls.next(Instant::now(), now) {
            let (client, tx) = (self.summary.client.clone(), self.summary.tx.clone());
            tokio::spawn(async move {
                let reply = dash::summarize(&client, &cfg, &job.pending.input)
                    .await
                    .map(|r| dash::clean_summary(&r, job.pending.error.as_deref()));
                tx.send((job, reply)).ok();
            });
        }
    }

    fn heartbeats(&mut self) {
        let now = Instant::now();
        let every = self.config.heartbeat_every;
        let ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let due: Vec<String> = self
            .lanes
            .iter()
            .filter(|(_, l)| heartbeat_due_with(l.last_frame, l.queue.is_empty(), now, every))
            .map(|(id, _)| id.clone())
            .collect();
        for id in due {
            if let Some(lane) = self.lanes.get_mut(&id) {
                lane.last_frame = now;
            }
            self.enqueue_follow_up_from(&id, heartbeat(&ts), HEARTBEAT_SOURCE);
        }
    }

    fn enqueue_follow_up(&mut self, seat: &str, env: Envelope) {
        self.enqueue_follow_up_from(seat, env, SUMMARY_SOURCE);
    }

    fn enqueue_follow_up_from(&mut self, seat: &str, env: Envelope, source: &str) {
        let Some(lane) = self.lanes.get_mut(seat) else {
            return;
        };
        if lane.queue.len() >= QUEUE_CAP {
            lane.warn("queue full; follow-up frame dropped");
            return;
        }
        lane.last_activity = Instant::now();
        self.cursors.hold(source, 0);
        lane.queue.push_back(Queued {
            env,
            source: source.into(),
            start: 0,
        });
    }

    async fn publish(&mut self) {
        let now = Instant::now();
        let ids: Vec<String> = self.lanes.keys().cloned().collect();
        for id in ids {
            let lane = self.lanes.get_mut(&id).expect("lane");
            if lane.queue.is_empty() {
                if lane.conn.is_some()
                    && now.duration_since(lane.last_activity) > self.config.idle_close
                {
                    if let Some(c) = lane.conn.take() {
                        c.disconnect().await.ok();
                    }
                }
                continue;
            }
            if now < lane.next_send {
                continue;
            }
            // Drop any leading single envelope that cannot fit FRAME_BUDGET even
            // after payload shrinking so one pathological event never wedges the lane.
            while let Some(front) = lane.queue.front_mut() {
                if enforce_budget(&mut front.env, FRAME_BUDGET) {
                    break;
                }
                let dropped = lane.queue.pop_front().expect("front");
                self.cursors.release(&dropped.source, dropped.start);
                lane.warn("dropped oversized single envelope exceeding frame budget");
            }
            if lane.queue.is_empty() {
                continue;
            }

            let keys = self.keys.get(&id).expect("key").clone();
            let mut take = 0;
            let mut batch: Vec<Envelope> = Vec::new();
            for q in lane.queue.iter() {
                let mut e = q.env.clone();
                e.seq = lane.seq + take as u64 + 1;
                batch.push(e);
                let size = seal(&batch)
                    .map(|v| v.to_string().len())
                    .unwrap_or(usize::MAX);
                if size > FRAME_BUDGET && take > 0 {
                    batch.pop();
                    break;
                }
                take += 1;
            }
            let reused = lane.conn.is_some();
            let result = async {
                let plain = seal(&batch)?;
                let ev = build_frame(&keys, &lane.owner, &plain)?;
                if lane.conn.is_none() {
                    let tag = lane.seat.auth_tag()?;
                    let c = tokio::time::timeout(
                        Duration::from_secs(15),
                        NostrWsConnection::connect_authenticated(
                            &lane.seat.relay,
                            &keys,
                            Some(&tag),
                        ),
                    )
                    .await
                    .map_err(|_| anyhow!("connect timeout"))??;
                    lane.conn = Some(c);
                }
                let conn = lane.conn.as_mut().expect("conn");
                let ok = tokio::time::timeout(Duration::from_secs(15), conn.send_event(ev))
                    .await
                    .map_err(|_| anyhow!("send timeout"))??;
                if ok.accepted {
                    Ok(())
                } else {
                    Err(anyhow!("refused: {}", ok.message))
                }
            }
            .await;
            match result {
                Ok(()) => {
                    lane.reconnected = false;
                    lane.last_frame = now;
                    lane.seq += take as u64;
                    lane.next_send = now + self.config.min_gap;
                    tracing::info!(seat = %lane.seat.name, events = take, "frame accepted");
                    self.accepted(&id, take);
                    if self.undurable {
                        return;
                    }
                }
                Err(e) => {
                    lane.conn = None;
                    let msg = e.to_string();
                    let delay =
                        retry_delay_with(&msg, reused, lane.reconnected, self.config.backoff);
                    lane.next_send = now + delay;
                    if delay.is_zero() {
                        lane.reconnected = true;
                        tracing::info!(seat = %lane.seat.name, "idle connection closed by relay; reconnecting now");
                    } else {
                        lane.warn(&format!(
                            "frame not published, retrying in {} s: {e}",
                            delay.as_secs()
                        ));
                    }
                }
            }
        }
    }
}

pub fn short_prefix(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

pub fn heartbeat_due(last_frame: Instant, queue_empty: bool, now: Instant) -> bool {
    heartbeat_due_with(last_frame, queue_empty, now, HEARTBEAT_EVERY)
}

pub fn heartbeat_due_with(
    last_frame: Instant,
    queue_empty: bool,
    now: Instant,
    every: Duration,
) -> bool {
    queue_empty && now.duration_since(last_frame) >= every
}

pub fn heartbeat(ts: &str) -> Envelope {
    Envelope {
        seq: 0,
        timestamp: ts.to_string(),
        kind: "seat_heartbeat".into(),
        agent_index: None,
        channel_id: None,
        session_id: None,
        turn_id: None,
        started_at: None,
        payload: {
            let mut d = serde_json::json!({"v": 1, "heartbeat": true});
            if let Some(h) = dash::host() {
                d["host"] = Value::String(h.into());
            }
            serde_json::json!({ "dash": d })
        },
        summarize: None,
    }
}

pub fn with_summary(end: &Envelope, summary: &str) -> Option<Envelope> {
    let mut next = end.clone();
    next.summarize = None;
    let d = next.payload.get_mut("dash")?;
    d["summary"] = Value::String(summary.to_string());
    Some(next)
}

pub fn retry_delay(err: &str, reused_conn: bool, already_reconnected: bool) -> Duration {
    retry_delay_with(err, reused_conn, already_reconnected, BACKOFF)
}

pub fn retry_delay_with(
    err: &str,
    reused_conn: bool,
    already_reconnected: bool,
    backoff: Duration,
) -> Duration {
    if reused_conn && !already_reconnected && err.contains("Connection closed unexpectedly") {
        Duration::ZERO
    } else {
        backoff
    }
}

/// `<brain>/<conversation>/.system_generated/logs/transcript.jsonl` files.
fn agy_transcripts(brain: &Path) -> Vec<PathBuf> {
    let Ok(dir) = std::fs::read_dir(brain) else {
        return Vec::new();
    };
    dir.flatten()
        .map(|e| e.path().join(".system_generated/logs/transcript.jsonl"))
        .filter(|p| p.is_file())
        .collect()
}

/// Untruncated USER_INPUT text from `transcript_full.jsonl`: the row with
/// `step` when `exact`, else the last one at or before `step`.
fn agy_user_input(full: &Path, step: Option<u64>, exact: bool) -> Option<String> {
    let f = std::fs::File::open(full).ok()?;
    let mut found = None;
    for line in BufReader::new(f).lines() {
        let Ok(line) = line else { break };
        if !line.contains("\"USER_INPUT\"") {
            continue;
        }
        let Ok(row) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        if row["type"] != "USER_INPUT" {
            continue;
        }
        let at = row["step_index"].as_u64();
        match (step, at) {
            (Some(s), Some(a)) if exact && a == s => {
                return row["content"].as_str().map(str::to_string)
            }
            (Some(s), Some(a)) if !exact && a <= s => {
                found = row["content"].as_str().map(str::to_string)
            }
            (Some(s), Some(a)) if a > s => break,
            _ => {}
        }
    }
    found
}

/// agy's own run state for a conversation: `(status, killed)` from
/// `<brain>/../conversation_summaries.db`, read-only. `None` when unknown.
fn agy_run_status(brain: &Path, conv: &str) -> Option<(String, bool)> {
    let db = match env_path("BUZZ_AGY_SUMMARIES_DB") {
        Some(p) => p,
        None => brain.parent()?.join("conversation_summaries.db"),
    };
    let uri = format!("file:{}?mode=ro", db.display());
    let conn = rusqlite::Connection::open_with_flags(
        uri,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
    )
    .ok()?;
    let _ = conn.busy_timeout(Duration::from_millis(200));
    conn.query_row(
        "SELECT status, killed FROM conversation_summaries WHERE conversation_id = ?1",
        [conv],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1).unwrap_or(false))),
    )
    .ok()
}

/// Goose seats whose sessions run on the gemini-cli provider (agy).
fn gemini_cli_seats(db: &Path) -> Result<HashSet<String>> {
    let uri = format!("file:{}?mode=ro", db.display());
    let conn = rusqlite::Connection::open_with_flags(
        uri,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
    )?;
    let _ = conn.busy_timeout(Duration::from_millis(500));
    let mut q = conn.prepare(
        "SELECT DISTINCT t.value FROM sessions s JOIN session_tags t ON t.session_id = s.id
         WHERE t.key = 'buzz.agent' AND s.provider_name = 'gemini-cli'",
    )?;
    let seats = q
        .query_map([], |r| r.get::<_, String>(0))?
        .flatten()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    Ok(seats)
}

fn goose_max_id(db: &Path) -> Result<u64> {
    let c = rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let _ = c.busy_timeout(Duration::from_millis(500));
    Ok(
        c.query_row("SELECT COALESCE(MAX(id),0) FROM messages", [], |r| {
            r.get::<_, i64>(0)
        })?
        .max(0) as u64,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::SystemTime;

    fn agy_fixture() -> Vec<Value> {
        let mut rows: Vec<Value> = include_str!("../tests/fixtures/agy-7d3e4828-tail.jsonl")
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        rows.sort_by_key(|row| row["step_index"].as_u64());
        rows
    }

    fn agy_poll_bridge() -> (tempfile::TempDir, Bridge, PathBuf, rusqlite::Connection) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let paths = Paths {
            identities: root.join("identities.json"),
            state_dir: root.join("state"),
            claude_projects: root.join("claude"),
            codex_sessions: root.join("codex"),
            goose_db: root.join("goose.db"),
            agy_brain: root.join("agy/brain"),
            cursors: root.join("cursors.json"),
            summaries: root.join("summaries.json"),
        };
        let owner = Keys::generate();
        let seat_key = Keys::generate();
        let seat = Seat {
            pubkey: seat_key.public_key().to_hex(),
            relay: "ws://127.0.0.1:9".into(),
            owner: owner.public_key().to_hex(),
            auth: String::new(),
            harness: "kvncrw.antigravity-acp/antigravity-acp".into(),
            name: "Neon".into(),
        };
        let seat_id = seat.pubkey.clone();
        let mut keys = HashMap::new();
        keys.insert(seat_id.clone(), seat_key);
        let bridge = Bridge::from_parts(paths.clone(), vec![seat], keys).unwrap();
        let logs = paths
            .agy_brain
            .join("7d3e4828")
            .join(".system_generated/logs");
        std::fs::create_dir_all(&logs).unwrap();
        let transcript = logs.join("transcript.jsonl");
        let summaries_path = paths
            .agy_brain
            .parent()
            .unwrap()
            .join("conversation_summaries.db");
        let db = rusqlite::Connection::open(summaries_path).unwrap();
        db.execute_batch(
            "CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, status TEXT, killed NUMERIC);
             INSERT INTO conversation_summaries VALUES ('7d3e4828', 'CASCADE_RUN_STATUS_IDLE', 0);",
        )
        .unwrap();

        let mut rows = agy_fixture();
        rows[0]["content"] = Value::String(format!(
            "<context>\nScope: thread\nChannel: c (#11111111-1111-4111-8111-111111111111)\nThread root: {}\nAgent: {}\n</context>",
            "c".repeat(64), seat_id
        ));
        let body = rows[..14]
            .iter()
            .map(|row| format!("{row}\n"))
            .collect::<String>();
        std::fs::write(&transcript, &body).unwrap();
        std::fs::write(logs.join("transcript_full.jsonl"), body).unwrap();
        (dir, bridge, transcript, db)
    }

    fn agy_real_rows(path: &str) -> Vec<Value> {
        path.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn agy_real_poll_bridge(
        conv: &str,
        mut rows: Vec<Value>,
    ) -> (tempfile::TempDir, Bridge, PathBuf, Vec<Value>) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let paths = Paths {
            identities: root.join("identities.json"),
            state_dir: root.join("state"),
            claude_projects: root.join("claude"),
            codex_sessions: root.join("codex"),
            goose_db: root.join("goose.db"),
            agy_brain: root.join("agy/brain"),
            cursors: root.join("cursors.json"),
            summaries: root.join("summaries.json"),
        };
        let owner = Keys::generate();
        let seat_key = Keys::generate();
        let seat = Seat {
            pubkey: seat_key.public_key().to_hex(),
            relay: "ws://127.0.0.1:9".into(),
            owner: owner.public_key().to_hex(),
            auth: String::new(),
            harness: "kvncrw.antigravity-acp/antigravity-acp".into(),
            name: "Neon".into(),
        };
        let seat_id = seat.pubkey.clone();
        let mut keys = HashMap::new();
        keys.insert(seat_id.clone(), seat_key);
        let bridge = Bridge::from_parts(paths.clone(), vec![seat], keys).unwrap();
        let logs = paths.agy_brain.join(conv).join(".system_generated/logs");
        std::fs::create_dir_all(&logs).unwrap();
        let transcript = logs.join("transcript.jsonl");
        std::fs::write(&transcript, "").unwrap();
        let summaries_path = paths
            .agy_brain
            .parent()
            .unwrap()
            .join("conversation_summaries.db");
        let db = rusqlite::Connection::open(summaries_path).unwrap();
        db.execute_batch(
            "CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, status TEXT, killed NUMERIC);",
        )
        .unwrap();
        db.execute(
            "INSERT INTO conversation_summaries VALUES (?1, 'CASCADE_RUN_STATUS_IDLE', 0)",
            [conv],
        )
        .unwrap();
        rows[0]["content"] = Value::String(format!(
            "<context>\nScope: thread\nChannel: c (#11111111-1111-4111-8111-111111111111)\nThread root: {}\nAgent: {}\n</context>",
            "c".repeat(64), seat_id
        ));
        std::fs::write(logs.join("transcript_full.jsonl"), format!("{}\n", rows[0])).unwrap();
        (dir, bridge, transcript, rows)
    }

    fn append_agy_rows(transcript: &Path, rows: &[Value]) {
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(transcript)
            .unwrap();
        for row in rows {
            writeln!(file, "{row}").unwrap();
        }
    }

    #[test]
    fn ended_status_waits_past_grace_for_retry_after_error() {
        let (_dir, mut bridge, transcript, _db) = agy_poll_bridge();
        let started = Instant::now();
        assert!(!bridge.poll_at(started).is_empty());
        assert!(bridge
            .poll_at(started + Duration::from_millis(1))
            .is_empty());
        std::fs::File::options()
            .write(true)
            .open(&transcript)
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(6))
            .unwrap();
        let _after_grace = bridge.poll_at(started + Duration::from_secs(6));
        assert!(
            bridge.turns.values().any(|(st, _)| st.turn.is_some()),
            "poll closed the ERROR_MESSAGE tail after five seconds"
        );

        let retry = agy_fixture().pop().unwrap();
        writeln!(
            std::fs::OpenOptions::new()
                .append(true)
                .open(&transcript)
                .unwrap(),
            "{retry}"
        )
        .unwrap();
        let items = bridge.poll_at(started + Duration::from_secs(7));
        let end = items
            .iter()
            .find(|item| item.env.kind == "turn_completed")
            .expect("poll must close the original turn after the late retry");
        assert_eq!(end.env.payload["dash"]["result"], "ok");
        assert_eq!(end.env.payload["dash"]["retries"], 1);
        assert_eq!(end.env.payload["dash"]["tokIn"], 322_522);
        assert_eq!(end.env.payload["dash"]["tokCacheRead"], 258_425);
    }

    #[test]
    fn trailing_agy_error_fails_only_at_silence_backstop() {
        let (_dir, mut bridge, transcript, _db) = agy_poll_bridge();
        let started = Instant::now();
        assert!(!bridge.poll_at(started).is_empty());
        assert!(bridge
            .poll_at(started + Duration::from_millis(1))
            .is_empty());
        std::fs::File::options()
            .write(true)
            .open(&transcript)
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(6))
            .unwrap();
        let _after_grace = bridge.poll_at(started + Duration::from_secs(6));
        assert!(bridge.poll_at(started + Duration::from_secs(12)).is_empty());
        assert!(
            bridge.turns.values().any(|(st, _)| st.turn.is_some()),
            "poll closed the ERROR_MESSAGE tail before the idle backstop"
        );

        let items = bridge.poll_at(started + AGY_TURN_IDLE + Duration::from_secs(1));
        let error = items
            .iter()
            .find(|item| item.env.kind == "turn_error")
            .expect("poll must fail an unretried error only at the idle backstop");
        assert_eq!(error.env.payload["dash"]["result"], "fail");
        assert_eq!(
            error.env.payload["error"],
            "agy run ended without a final response"
        );
    }

    fn assert_real_agy_pending_gap_stays_single(
        conv: &str,
        rows: Vec<Value>,
        pending_step: u64,
        expected_gap_secs: u64,
        expected_tools: u64,
    ) {
        let (_dir, mut bridge, transcript, rows) = agy_real_poll_bridge(conv, rows);
        let pending = rows
            .iter()
            .position(|row| row["step_index"].as_u64() == Some(pending_step))
            .unwrap();
        append_agy_rows(&transcript, &rows[..=pending]);
        let started = Instant::now();
        let mut items = bridge.poll_at(started);
        let origin =
            chrono::DateTime::parse_from_rfc3339(rows[pending]["created_at"].as_str().unwrap())
                .unwrap();
        let mut next_poll = 2_u64;

        for row in &rows[pending + 1..] {
            let at = chrono::DateTime::parse_from_rfc3339(row["created_at"].as_str().unwrap())
                .unwrap()
                .signed_duration_since(origin)
                .num_seconds()
                .max(0) as u64;
            while next_poll < at {
                items.extend(bridge.poll_at(started + Duration::from_secs(next_poll)));
                assert!(
                    bridge.turns.values().any(|(st, _)| st.turn.is_some()),
                    "poll split the real {conv} turn with tool step {pending_step} still pending at +{next_poll}s"
                );
                next_poll += 2;
            }
            append_agy_rows(&transcript, std::slice::from_ref(row));
            items.extend(bridge.poll_at(started + Duration::from_secs(at)));
            next_poll = next_poll.max(at + 2);
        }

        assert!(next_poll > expected_gap_secs);
        let completed: Vec<_> = items
            .iter()
            .filter(|item| item.env.kind == "turn_completed")
            .collect();
        assert_eq!(completed.len(), 1, "real {conv} must close as one row");
        let dash = &completed[0].env.payload["dash"];
        assert_eq!(dash["result"], "ok");
        assert_eq!(dash["tools"], expected_tools);
    }

    #[test]
    fn real_396fa04a_turn_stays_single_across_28_second_pending_tool() {
        assert_real_agy_pending_gap_stays_single(
            "396fa04a-b2b-46a1-a5c5",
            agy_real_rows(include_str!("../tests/fixtures/agy-396fa04a-turn.jsonl")),
            64,
            28,
            51,
        );
    }

    #[test]
    fn real_470b2b84_turn_stays_single_across_42_second_pending_tool() {
        let rows = agy_real_rows(include_str!("../tests/fixtures/agy-470b2b84-turn.jsonl"));
        assert_real_agy_pending_gap_stays_single("470b2b84-6522-4683-84b8", rows, 13, 42, 17);
    }

    #[test]
    fn short_prefix_never_panics_on_short_or_multibyte_strings() {
        assert_eq!(short_prefix("", 8), "");
        assert_eq!(short_prefix("abc", 8), "abc");
        assert_eq!(short_prefix("ééééééééé", 8), "éééééééé");
    }

    #[test]
    fn cursor_never_passes_an_unacked_item_and_prunes_deleted_files() {
        let dir = tempfile::tempdir().unwrap();
        let existing = dir.path().join("alive.jsonl");
        std::fs::write(&existing, "x\n").unwrap();
        let gone = dir.path().join("gone.jsonl");

        let mut c = Cursors::default();
        c.read.insert(existing.display().to_string(), 300);
        c.read.insert(gone.display().to_string(), 50);
        c.read.insert("goose".into(), 10);
        c.hold(&existing.display().to_string(), 100);
        assert_eq!(c.safe()[&existing.display().to_string()], 100);
        c.prune_missing();
        assert!(!c.read.contains_key(&gone.display().to_string()));
        assert!(c.read.contains_key(&existing.display().to_string()));
        assert!(c.read.contains_key("goose"));
    }

    #[test]
    fn idle_close_gets_one_immediate_reconnect() {
        let closed = "Connection closed unexpectedly";
        assert_eq!(retry_delay(closed, true, false), Duration::ZERO);
        assert_eq!(retry_delay(closed, true, true), BACKOFF);
        assert_eq!(retry_delay(closed, false, false), BACKOFF);
        assert_eq!(retry_delay("refused: rate-limited", true, false), BACKOFF);
    }

    #[test]
    fn idle_seat_beats_every_ten_minutes_and_names_no_turn() {
        let t0 = Instant::now();
        assert!(!heartbeat_due(t0, true, t0 + Duration::from_secs(599)));
        assert!(heartbeat_due(t0, true, t0 + Duration::from_secs(600)));
        assert!(!heartbeat_due(t0, false, t0 + Duration::from_secs(900)));
        let hb = heartbeat("2026-12-01T12:00:00.000Z");
        let v = serde_json::to_value(&hb).unwrap();
        assert_eq!(v["kind"], "seat_heartbeat");
        assert!(v["turnId"].is_null() && v["channelId"].is_null());
        assert_eq!(v["payload"]["dash"]["heartbeat"], true);
    }
}
