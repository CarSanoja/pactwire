//! Async `tokio`/`axum` zero-knowledge blind mailbox relay and `rustls` client.
//!
//! Security properties:
//! - Blind relay sees ONLY opaque 32-hex mailbox IDs and ChaCha20-Poly1305 ciphertexts.
//! - Write-once handshake slots prevent third-party MITM slot hijacking (`409 Conflict`).
//! - Zero-OS-thread async long-polling via `tokio::sync::Notify` scales to tens of thousands
//!   of parked peers with bounded memory (`max_mailboxes`, `max_frames_per_mailbox`, TTL).
//! - Per-IP sliding-window rate limiting (`429 Too Many Requests`) and 256 KiB body cap.
//! - `RelayClient` enforces `http://` / `https://` scheme validation and disables redirects.

use crate::crypto::{HandshakeBundle, PeerRole, WireEnvelope};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Notify};
use url::Url;

pub const DEFAULT_MAX_MAILBOXES: usize = 512;
pub const DEFAULT_MAX_FRAMES_PER_MAILBOX: usize = 128;
pub const DEFAULT_TTL_SECS: u64 = 1_800;
pub const DEFAULT_RATE_LIMIT_PER_MIN: usize = 600;
pub const MAX_BODY_BYTES: usize = 262_144; // 256 KiB
pub const MAX_HANDSHAKE_CIPHERTEXT_B64: usize = 8_192;
pub const MAX_LONG_POLL_SECS: f64 = 30.0;

#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub max_mailboxes: usize,
    pub max_frames_per_mailbox: usize,
    pub ttl: Duration,
    pub rate_limit_per_min: usize,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            max_mailboxes: DEFAULT_MAX_MAILBOXES,
            max_frames_per_mailbox: DEFAULT_MAX_FRAMES_PER_MAILBOX,
            ttl: Duration::from_secs(DEFAULT_TTL_SECS),
            rate_limit_per_min: DEFAULT_RATE_LIMIT_PER_MIN,
        }
    }
}

#[derive(Debug, Error)]
pub enum RelayError {
    #[error("invalid relay URL: {0}")]
    InvalidUrl(String),
    #[error("HTTP transport error: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("relay returned HTTP {status}: {body}")]
    HttpStatus { status: u16, body: String },
    #[error("unexpected relay JSON payload: {0}")]
    InvalidResponse(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredFrame {
    pub id: u64,
    pub envelope: WireEnvelope,
}

struct MailboxState {
    created_at: Instant,
    updated_at: Instant,
    initiator_handshake: Option<HandshakeBundle>,
    responder_handshake: Option<HandshakeBundle>,
    frames: Vec<StoredFrame>,
    next_frame_id: u64,
    notify: Arc<Notify>,
}

impl MailboxState {
    fn new(now: Instant) -> Self {
        Self {
            created_at: now,
            updated_at: now,
            initiator_handshake: None,
            responder_handshake: None,
            frames: Vec::new(),
            next_frame_id: 1,
            notify: Arc::new(Notify::new()),
        }
    }

    fn handshake_slot(&self, role: PeerRole) -> &Option<HandshakeBundle> {
        match role {
            PeerRole::Initiator => &self.initiator_handshake,
            PeerRole::Responder => &self.responder_handshake,
        }
    }

    fn handshake_slot_mut(&mut self, role: PeerRole) -> &mut Option<HandshakeBundle> {
        match role {
            PeerRole::Initiator => &mut self.initiator_handshake,
            PeerRole::Responder => &mut self.responder_handshake,
        }
    }
}

struct RelayInner {
    mailboxes: HashMap<String, MailboxState>,
    rate_windows: HashMap<IpAddr, VecDeque<Instant>>,
}

/// In-memory zero-knowledge blind mailbox store with bounded memory and async notifications.
pub struct BlindRelayStore {
    config: RelayConfig,
    inner: Mutex<RelayInner>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RelayStats {
    pub mailboxes: usize,
    pub frames: usize,
}

pub fn is_valid_mailbox_id(mailbox_id: &str) -> bool {
    let len = mailbox_id.len();
    (32..=64).contains(&len)
        && mailbox_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Debug, PartialEq, Eq)]
pub enum HandshakePutResult {
    Stored,
    IdempotentReplay,
    Conflict,
    CapacityExceeded,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FramePutResult {
    Stored(u64),
    MailboxFull,
    CapacityExceeded,
}

impl BlindRelayStore {
    pub fn new(config: RelayConfig) -> Self {
        Self {
            config,
            inner: Mutex::new(RelayInner {
                mailboxes: HashMap::new(),
                rate_windows: HashMap::new(),
            }),
        }
    }

    fn evict_expired(inner: &mut RelayInner, ttl: Duration, now: Instant) {
        inner
            .mailboxes
            .retain(|_, mb| now.duration_since(mb.updated_at) <= ttl);
        let window = Duration::from_secs(60);
        inner.rate_windows.retain(|_, q| {
            while let Some(&front) = q.front() {
                if now.duration_since(front) > window {
                    q.pop_front();
                } else {
                    break;
                }
            }
            !q.is_empty()
        });
    }

    pub fn check_rate_limit(&self, ip: IpAddr) -> bool {
        if self.config.rate_limit_per_min == 0 {
            return true;
        }
        let now = Instant::now();
        let window = Duration::from_secs(60);
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let q = inner.rate_windows.entry(ip).or_default();
        while let Some(&front) = q.front() {
            if now.duration_since(front) > window {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= self.config.rate_limit_per_min {
            return false;
        }
        q.push_back(now);
        true
    }

    fn get_or_create_mailbox<'a>(
        inner: &'a mut RelayInner,
        mailbox_id: &str,
        max_mailboxes: usize,
        now: Instant,
    ) -> Option<&'a mut MailboxState> {
        if !inner.mailboxes.contains_key(mailbox_id) {
            if inner.mailboxes.len() >= max_mailboxes {
                // Evict least-recently-updated mailbox if at capacity only if expired;
                // otherwise reject with capacity error to prevent eviction DoS.
                return None;
            }
            inner
                .mailboxes
                .insert(mailbox_id.to_string(), MailboxState::new(now));
        }
        let mb = inner.mailboxes.get_mut(mailbox_id)?;
        mb.updated_at = now;
        Some(mb)
    }

    pub fn put_handshake(
        &self,
        mailbox_id: &str,
        bundle: HandshakeBundle,
    ) -> (HandshakePutResult, Option<Arc<Notify>>) {
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::evict_expired(&mut inner, self.config.ttl, now);
        let Some(mb) =
            Self::get_or_create_mailbox(&mut inner, mailbox_id, self.config.max_mailboxes, now)
        else {
            return (HandshakePutResult::CapacityExceeded, None);
        };
        let slot = mb.handshake_slot_mut(bundle.role);
        if let Some(existing) = slot.as_ref() {
            if existing.ciphertext_b64 == bundle.ciphertext_b64 {
                return (HandshakePutResult::IdempotentReplay, None);
            }
            return (HandshakePutResult::Conflict, None);
        }
        *slot = Some(bundle);
        let notify = Arc::clone(&mb.notify);
        (HandshakePutResult::Stored, Some(notify))
    }

    pub fn get_handshake_or_notify(
        &self,
        mailbox_id: &str,
        role: PeerRole,
    ) -> (Option<HandshakeBundle>, Option<Arc<Notify>>) {
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::evict_expired(&mut inner, self.config.ttl, now);
        if let Some(mb) = inner.mailboxes.get_mut(mailbox_id) {
            mb.updated_at = now;
            if let Some(bundle) = mb.handshake_slot(role).clone() {
                return (Some(bundle), None);
            }
            return (None, Some(Arc::clone(&mb.notify)));
        }
        if inner.mailboxes.len() < self.config.max_mailboxes {
            let mb = MailboxState::new(now);
            let notify = Arc::clone(&mb.notify);
            inner.mailboxes.insert(mailbox_id.to_string(), mb);
            return (None, Some(notify));
        }
        (None, None)
    }

    pub fn put_frame(
        &self,
        mailbox_id: &str,
        envelope: WireEnvelope,
    ) -> (FramePutResult, Option<Arc<Notify>>) {
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::evict_expired(&mut inner, self.config.ttl, now);
        let Some(mb) =
            Self::get_or_create_mailbox(&mut inner, mailbox_id, self.config.max_mailboxes, now)
        else {
            return (FramePutResult::CapacityExceeded, None);
        };
        if mb.frames.len() >= self.config.max_frames_per_mailbox {
            return (FramePutResult::MailboxFull, None);
        }
        let id = mb.next_frame_id;
        mb.next_frame_id += 1;
        mb.frames.push(StoredFrame { id, envelope });
        let notify = Arc::clone(&mb.notify);
        (FramePutResult::Stored(id), Some(notify))
    }

    pub fn get_frames_or_notify(
        &self,
        mailbox_id: &str,
        after_id: u64,
        direction: Option<u32>,
    ) -> (Vec<StoredFrame>, Option<Arc<Notify>>) {
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::evict_expired(&mut inner, self.config.ttl, now);
        if let Some(mb) = inner.mailboxes.get_mut(mailbox_id) {
            mb.updated_at = now;
            let matched: Vec<StoredFrame> = mb
                .frames
                .iter()
                .filter(|f| {
                    f.id > after_id && direction.map_or(true, |dir| f.envelope.direction == dir)
                })
                .cloned()
                .collect();
            if !matched.is_empty() {
                return (matched, None);
            }
            return (Vec::new(), Some(Arc::clone(&mb.notify)));
        }
        if inner.mailboxes.len() < self.config.max_mailboxes {
            let mb = MailboxState::new(now);
            let notify = Arc::clone(&mb.notify);
            inner.mailboxes.insert(mailbox_id.to_string(), mb);
            return (Vec::new(), Some(notify));
        }
        (Vec::new(), None)
    }

    pub fn stats(&self) -> RelayStats {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let frames = inner.mailboxes.values().map(|m| m.frames.len()).sum();
        RelayStats {
            mailboxes: inner.mailboxes.len(),
            frames,
        }
    }

    /// Audit helper for Hypothesis H1: dump every raw byte persisted on the blind relay.
    pub fn dump_raw_wire_bytes(&self) -> Vec<u8> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for (mb_id, mb) in &inner.mailboxes {
            let record = json!({
                "mailbox_id": mb_id,
                "created_age_ms": mb.created_at.elapsed().as_millis(),
                "initiator_handshake": mb.initiator_handshake,
                "responder_handshake": mb.responder_handshake,
                "frames": mb.frames,
            });
            if let Ok(mut bytes) = serde_json::to_vec(&record) {
                out.append(&mut bytes);
                out.push(b'\n');
            }
        }
        out
    }

    /// Audit helper for Hypothesis H7: return decoded ciphertext byte lengths for a mailbox.
    pub fn frame_ciphertext_lengths(&self, mailbox_id: &str) -> Vec<usize> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(mb) = inner.mailboxes.get(mailbox_id) else {
            return Vec::new();
        };
        mb.frames
            .iter()
            .filter_map(|f| B64.decode(&f.envelope.ciphertext_b64).ok().map(|b| b.len()))
            .collect()
    }

    /// Audit helper for UI / diagnostics: snapshot raw envelopes stored in a mailbox.
    pub fn list_raw_frames(&self, mailbox_id: &str) -> Vec<StoredFrame> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .mailboxes
            .get(mailbox_id)
            .map(|m| m.frames.clone())
            .unwrap_or_default()
    }
}

#[derive(Deserialize)]
struct WaitQuery {
    #[serde(default)]
    wait: Option<f64>,
}

#[derive(Deserialize)]
struct FramesQuery {
    #[serde(default)]
    after: u64,
    #[serde(default)]
    direction: Option<u32>,
    #[serde(default)]
    wait: Option<f64>,
}

#[derive(Debug, Serialize, Deserialize)]
struct HandshakePollResponse {
    ready: bool,
    bundle: Option<HandshakeBundle>,
}

#[derive(Debug, Serialize, Deserialize)]
struct FramesPollResponse {
    frames: Vec<StoredFrame>,
}

fn json_error(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({ "error": msg }))).into_response()
}

fn clamp_wait(raw: Option<f64>) -> Duration {
    let secs = raw.unwrap_or(0.0);
    if !secs.is_finite() || secs <= 0.0 {
        return Duration::ZERO;
    }
    Duration::from_secs_f64(secs.min(MAX_LONG_POLL_SECS))
}

async fn security_headers_middleware(req: Request<axum::body::Body>, next: Next) -> Response {
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    res
}

async fn healthz_handler(State(store): State<Arc<BlindRelayStore>>) -> impl IntoResponse {
    let stats = store.stats();
    Json(json!({
        "status": "ok",
        "version": crate::VERSION,
        "mailboxes": stats.mailboxes,
        "frames": stats.frames,
        "zero_knowledge": true,
    }))
}

async fn post_handshake_handler(
    State(store): State<Arc<BlindRelayStore>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(mailbox_id): Path<String>,
    Json(bundle): Json<HandshakeBundle>,
) -> Response {
    if !store.check_rate_limit(addr.ip()) {
        return json_error(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
    }
    if !is_valid_mailbox_id(&mailbox_id) {
        return json_error(StatusCode::BAD_REQUEST, "invalid mailbox_id");
    }
    if bundle.mailbox_id != mailbox_id {
        return json_error(StatusCode::BAD_REQUEST, "mailbox_id body/path mismatch");
    }
    if bundle.ciphertext_b64.is_empty()
        || bundle.ciphertext_b64.len() > MAX_HANDSHAKE_CIPHERTEXT_B64
    {
        return json_error(StatusCode::BAD_REQUEST, "invalid handshake ciphertext size");
    }
    let (res, notify) = store.put_handshake(&mailbox_id, bundle);
    if let Some(n) = notify {
        n.notify_waiters();
    }
    match res {
        HandshakePutResult::Stored => (
            StatusCode::CREATED,
            Json(json!({ "stored": true, "idempotent": false })),
        )
            .into_response(),
        HandshakePutResult::IdempotentReplay => (
            StatusCode::OK,
            Json(json!({ "stored": true, "idempotent": true })),
        )
            .into_response(),
        HandshakePutResult::Conflict => json_error(
            StatusCode::CONFLICT,
            "handshake slot already occupied by a different bundle",
        ),
        HandshakePutResult::CapacityExceeded => {
            json_error(StatusCode::TOO_MANY_REQUESTS, "relay mailbox capacity full")
        }
    }
}

async fn get_handshake_handler(
    State(store): State<Arc<BlindRelayStore>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path((mailbox_id, role_str)): Path<(String, String)>,
    Query(query): Query<WaitQuery>,
) -> Response {
    if !store.check_rate_limit(addr.ip()) {
        return json_error(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
    }
    if !is_valid_mailbox_id(&mailbox_id) {
        return json_error(StatusCode::BAD_REQUEST, "invalid mailbox_id");
    }
    let Ok(role) = PeerRole::parse(&role_str) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid role");
    };
    let wait_dur = clamp_wait(query.wait);
    let deadline = Instant::now() + wait_dur;

    loop {
        let (maybe_bundle, maybe_notify) = store.get_handshake_or_notify(&mailbox_id, role);
        if let Some(bundle) = maybe_bundle {
            return (
                StatusCode::OK,
                Json(HandshakePollResponse {
                    ready: true,
                    bundle: Some(bundle),
                }),
            )
                .into_response();
        }
        let now = Instant::now();
        if now >= deadline {
            return (
                StatusCode::OK,
                Json(HandshakePollResponse {
                    ready: false,
                    bundle: None,
                }),
            )
                .into_response();
        }
        let Some(notify) = maybe_notify else {
            return json_error(StatusCode::TOO_MANY_REQUESTS, "relay mailbox capacity full");
        };
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        // Re-check after registering waiter so concurrent `notify_waiters()` cannot be missed.
        if let (Some(bundle), _) = store.get_handshake_or_notify(&mailbox_id, role) {
            return (
                StatusCode::OK,
                Json(HandshakePollResponse {
                    ready: true,
                    bundle: Some(bundle),
                }),
            )
                .into_response();
        }
        let remaining = deadline.saturating_duration_since(now);
        let _ = tokio::time::timeout(remaining, notified).await;
    }
}

async fn post_frame_handler(
    State(store): State<Arc<BlindRelayStore>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(mailbox_id): Path<String>,
    Json(envelope): Json<WireEnvelope>,
) -> Response {
    if !store.check_rate_limit(addr.ip()) {
        return json_error(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
    }
    if !is_valid_mailbox_id(&mailbox_id) {
        return json_error(StatusCode::BAD_REQUEST, "invalid mailbox_id");
    }
    if envelope.direction != 1 && envelope.direction != 2 {
        return json_error(StatusCode::BAD_REQUEST, "direction must be 1 or 2");
    }
    if envelope.frame_type.is_empty()
        || envelope.frame_type.len() > 32
        || !envelope.frame_type.is_ascii()
    {
        return json_error(StatusCode::BAD_REQUEST, "invalid frame_type");
    }
    if envelope.ciphertext_b64.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "empty ciphertext_b64");
    }
    let (res, notify) = store.put_frame(&mailbox_id, envelope);
    if let Some(n) = notify {
        n.notify_waiters();
    }
    match res {
        FramePutResult::Stored(id) => {
            (StatusCode::CREATED, Json(json!({ "id": id }))).into_response()
        }
        FramePutResult::MailboxFull => json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "mailbox frame limit exceeded",
        ),
        FramePutResult::CapacityExceeded => {
            json_error(StatusCode::TOO_MANY_REQUESTS, "relay mailbox capacity full")
        }
    }
}

async fn get_frames_handler(
    State(store): State<Arc<BlindRelayStore>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(mailbox_id): Path<String>,
    Query(query): Query<FramesQuery>,
) -> Response {
    if !store.check_rate_limit(addr.ip()) {
        return json_error(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
    }
    if !is_valid_mailbox_id(&mailbox_id) {
        return json_error(StatusCode::BAD_REQUEST, "invalid mailbox_id");
    }
    if let Some(dir) = query.direction {
        if dir != 1 && dir != 2 {
            return json_error(StatusCode::BAD_REQUEST, "direction must be 1 or 2");
        }
    }
    let wait_dur = clamp_wait(query.wait);
    let deadline = Instant::now() + wait_dur;

    loop {
        let (frames, maybe_notify) =
            store.get_frames_or_notify(&mailbox_id, query.after, query.direction);
        if !frames.is_empty() {
            return (StatusCode::OK, Json(FramesPollResponse { frames })).into_response();
        }
        let now = Instant::now();
        if now >= deadline {
            return (
                StatusCode::OK,
                Json(FramesPollResponse { frames: Vec::new() }),
            )
                .into_response();
        }
        let Some(notify) = maybe_notify else {
            return json_error(StatusCode::TOO_MANY_REQUESTS, "relay mailbox capacity full");
        };
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        // Re-check after registering waiter so concurrent `notify_waiters()` cannot be missed.
        let (rechecked, _) = store.get_frames_or_notify(&mailbox_id, query.after, query.direction);
        if !rechecked.is_empty() {
            return (
                StatusCode::OK,
                Json(FramesPollResponse { frames: rechecked }),
            )
                .into_response();
        }
        let remaining = deadline.saturating_duration_since(now);
        let _ = tokio::time::timeout(remaining, notified).await;
    }
}

pub fn build_relay_router(store: Arc<BlindRelayStore>) -> Router {
    Router::new()
        .route("/healthz", get(healthz_handler))
        .route(
            "/v1/mailboxes/{mailbox_id}/handshake",
            post(post_handshake_handler),
        )
        .route(
            "/v1/mailboxes/{mailbox_id}/handshake/{role}",
            get(get_handshake_handler),
        )
        .route(
            "/v1/mailboxes/{mailbox_id}/frames",
            post(post_frame_handler).get(get_frames_handler),
        )
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn(security_headers_middleware))
        .with_state(store)
}

/// Handle for a running async `tokio`/`axum` blind relay server.
pub struct RelayServerHandle {
    addr: SocketAddr,
    store: Arc<BlindRelayStore>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<tokio::task::JoinHandle<()>>,
}

impl RelayServerHandle {
    pub async fn spawn(host: &str, port: u16, config: RelayConfig) -> Result<Self, RelayError> {
        let store = Arc::new(BlindRelayStore::new(config));
        let router = build_relay_router(Arc::clone(&store));
        let listener = TcpListener::bind((host, port)).await?;
        let addr = listener.local_addr()?;
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let join_handle = tokio::spawn(async move {
            let service = router.into_make_service_with_connect_info::<SocketAddr>();
            let _ = axum::serve(listener, service)
                .with_graceful_shutdown(async {
                    let _ = shutdown_rx.await;
                })
                .await;
        });
        Ok(Self {
            addr,
            store,
            shutdown_tx: Some(shutdown_tx),
            join_handle: Some(join_handle),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn store(&self) -> Arc<BlindRelayStore> {
        Arc::clone(&self.store)
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(jh) = self.join_handle.take() {
            let _ = jh.await;
        }
    }
}

impl Drop for RelayServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Hardened async HTTP client (`rustls-tls`, no redirects, fail-closed `http`/`https` validation).
#[derive(Clone)]
pub struct RelayClient {
    base_url: String,
    http: reqwest::Client,
}

impl RelayClient {
    pub fn new(base_url: &str) -> Result<Self, RelayError> {
        let parsed =
            Url::parse(base_url.trim()).map_err(|e| RelayError::InvalidUrl(e.to_string()))?;
        match parsed.scheme() {
            "http" | "https" => {}
            other => {
                return Err(RelayError::InvalidUrl(format!(
                    "unsupported URL scheme '{other}'; only http/https allowed"
                )));
            }
        }
        if parsed.host_str().is_none() {
            return Err(RelayError::InvalidUrl("relay URL missing host".into()));
        }
        let normalized = parsed.as_str().trim_end_matches('/').to_string();
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(40))
            .user_agent(format!("pactwire/{}", crate::VERSION))
            .build()?;
        Ok(Self {
            base_url: normalized,
            http,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub async fn healthz(&self) -> Result<Value, RelayError> {
        let url = format!("{}/healthz", self.base_url);
        let resp = self.http.get(url).send().await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(RelayError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }
        Ok(resp.json::<Value>().await?)
    }

    pub async fn post_handshake(
        &self,
        mailbox_id: &str,
        bundle: &HandshakeBundle,
    ) -> Result<(), RelayError> {
        let url = format!("{}/v1/mailboxes/{mailbox_id}/handshake", self.base_url);
        let resp = self.http.post(url).json(bundle).send().await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(RelayError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }
        Ok(())
    }

    pub async fn get_handshake(
        &self,
        mailbox_id: &str,
        role: PeerRole,
        wait_secs: f64,
    ) -> Result<Option<HandshakeBundle>, RelayError> {
        let wait = wait_secs.clamp(0.0, MAX_LONG_POLL_SECS);
        let url = format!(
            "{}/v1/mailboxes/{mailbox_id}/handshake/{}?wait={wait:.2}",
            self.base_url,
            role.as_str()
        );
        let resp = self.http.get(url).send().await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(RelayError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }
        let parsed: HandshakePollResponse = resp.json().await?;
        Ok(if parsed.ready { parsed.bundle } else { None })
    }

    pub async fn post_frame(
        &self,
        mailbox_id: &str,
        envelope: &WireEnvelope,
    ) -> Result<u64, RelayError> {
        let url = format!("{}/v1/mailboxes/{mailbox_id}/frames", self.base_url);
        let resp = self.http.post(url).json(envelope).send().await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(RelayError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }
        let body: Value = resp.json().await?;
        body.get("id")
            .and_then(Value::as_u64)
            .ok_or_else(|| RelayError::InvalidResponse("missing frame id".into()))
    }

    pub async fn get_frames(
        &self,
        mailbox_id: &str,
        after_id: u64,
        direction: Option<u32>,
        wait_secs: f64,
    ) -> Result<Vec<StoredFrame>, RelayError> {
        let wait = wait_secs.clamp(0.0, MAX_LONG_POLL_SECS);
        let mut url = format!(
            "{}/v1/mailboxes/{mailbox_id}/frames?after={after_id}&wait={wait:.2}",
            self.base_url
        );
        if let Some(dir) = direction {
            url.push_str(&format!("&direction={dir}"));
        }
        let resp = self.http.get(url).send().await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(RelayError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }
        let parsed: FramesPollResponse = resp.json().await?;
        Ok(parsed.frames)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{
        generate_invite_code, sha256_hex, HandshakePeer, IdentityKeypair, DIR_INIT_TO_RESP,
        DIR_RESP_TO_INIT,
    };

    #[tokio::test]
    async fn zero_knowledge_relay_proves_h1_no_leaks_and_h7_uniform_wire_sizes() {
        let relay = RelayServerHandle::spawn("127.0.0.1", 0, RelayConfig::default())
            .await
            .expect("spawn relay");
        let client = RelayClient::new(&relay.url()).expect("client");

        let health = client.healthz().await.expect("healthz");
        assert_eq!(health["status"], "ok");
        assert_eq!(health["zero_knowledge"], true);

        let invite = generate_invite_code();
        let alice_id = IdentityKeypair::generate();
        let bob_id = IdentityKeypair::generate();

        let m_a = sha256_hex(b"manifest-a");
        let m_b = sha256_hex(b"manifest-b");
        let mut alice_hs =
            HandshakePeer::new(PeerRole::Initiator, &invite, &alice_id, &m_a).expect("alice hs");
        let mut bob_hs =
            HandshakePeer::new(PeerRole::Responder, &invite, &bob_id, &m_b).expect("bob hs");

        let mailbox = alice_hs.mailbox_id.clone();

        // Start Bob long-polling BEFORE Alice posts handshake to prove async Notify wakeups!
        let poll_client = client.clone();
        let poll_mb = mailbox.clone();
        let wait_task = tokio::spawn(async move {
            poll_client
                .get_handshake(&poll_mb, PeerRole::Initiator, 5.0)
                .await
        });

        tokio::time::sleep(Duration::from_millis(30)).await;
        client
            .post_handshake(&mailbox, &alice_hs.create_bundle().expect("a bundle"))
            .await
            .expect("post a");
        client
            .post_handshake(&mailbox, &bob_hs.create_bundle().expect("b bundle"))
            .await
            .expect("post b");

        let fetched_alice = wait_task
            .await
            .expect("join")
            .expect("poll")
            .expect("alice bundle ready");
        let fetched_bob = client
            .get_handshake(&mailbox, PeerRole::Responder, 1.0)
            .await
            .expect("get bob")
            .expect("bob bundle ready");

        let mut alice_ch = alice_hs.complete(&fetched_bob).expect("alice complete");
        let mut bob_ch = bob_hs.complete(&fetched_alice).expect("bob complete");
        assert_eq!(alice_ch.sas_phrase, bob_ch.sas_phrase);

        // Send a tiny payload and a much larger payload: both must hit identical 528B ciphertext length!
        let secret_msg_1 = json!({"note": "ULTRA_SECRET_TOKEN_ALPHA_9981"});
        let secret_msg_2 = json!({
            "note": "BETA_LONGER_SECRET_PAYLOAD_CONFIDENTIAL_BUDGET_9400_USD_WITH_EXTRA_TEXT",
            "slots": ["2026-12-28T14:00Z", "2026-12-29T16:00Z", "2026-12-30T11:00Z"]
        });

        let env1 = alice_ch.encrypt_frame("MSG", &secret_msg_1).expect("enc 1");
        let env2 = alice_ch.encrypt_frame("MSG", &secret_msg_2).expect("enc 2");
        client.post_frame(&mailbox, &env1).await.expect("post 1");
        client.post_frame(&mailbox, &env2).await.expect("post 2");

        let frames = client
            .get_frames(&mailbox, 0, Some(DIR_INIT_TO_RESP), 1.0)
            .await
            .expect("get frames");
        assert_eq!(frames.len(), 2);

        let dec1 = bob_ch.decrypt_frame(&frames[0].envelope).expect("dec 1");
        let dec2 = bob_ch.decrypt_frame(&frames[1].envelope).expect("dec 2");
        assert_eq!(dec1, secret_msg_1);
        assert_eq!(dec2, secret_msg_2);

        // Reply back to verify reverse direction
        let reply = bob_ch
            .encrypt_frame("MSG", &json!({"ack": "CONFIRMED_BOB_REPLY"}))
            .expect("reply");
        client.post_frame(&mailbox, &reply).await.expect("post r");
        let back = client
            .get_frames(&mailbox, 0, Some(DIR_RESP_TO_INIT), 1.0)
            .await
            .expect("get back");
        assert_eq!(back.len(), 1);
        assert_eq!(
            alice_ch.decrypt_frame(&back[0].envelope).expect("dec back")["ack"],
            "CONFIRMED_BOB_REPLY"
        );

        // H1 check: dump EVERY raw byte held by the blind relay!
        let raw_wire = String::from_utf8_lossy(&relay.store().dump_raw_wire_bytes()).to_string();
        for forbidden in [
            invite.as_str(),
            alice_id.public_hex().as_str(),
            bob_id.public_hex().as_str(),
            "ULTRA_SECRET_TOKEN_ALPHA_9981",
            "BETA_LONGER_SECRET_PAYLOAD_CONFIDENTIAL_BUDGET_9400_USD_WITH_EXTRA_TEXT",
            "CONFIRMED_BOB_REPLY",
            alice_ch.sas_phrase.as_str(),
        ] {
            assert!(
                !raw_wire.contains(forbidden),
                "H1 violation: relay leaked '{forbidden}'"
            );
        }

        // H7 check: all 3 frames of vastly different plaintext lengths share exact 528B wire length!
        let lens = relay.store().frame_ciphertext_lengths(&mailbox);
        assert_eq!(lens, vec![528, 528, 528]);

        relay.shutdown().await;
    }

    #[tokio::test]
    async fn relay_blocks_handshake_hijack_rate_limit_and_invalid_schemes() {
        // Fail-closed URL validation
        assert!(RelayClient::new("file:///etc/passwd").is_err());
        assert!(RelayClient::new("ftp://example.com").is_err());
        assert!(RelayClient::new("not-a-url").is_err());

        let cfg = RelayConfig {
            rate_limit_per_min: 10,
            ..RelayConfig::default()
        };
        let relay = RelayServerHandle::spawn("127.0.0.1", 0, cfg)
            .await
            .expect("spawn");
        let client = RelayClient::new(&relay.url()).expect("client");

        let invite = generate_invite_code();
        let alice_id = IdentityKeypair::generate();
        let mallory_id = IdentityKeypair::generate();

        let m_a = sha256_hex(b"manifest-a");
        let m_m = sha256_hex(b"manifest-m");
        let alice_hs =
            HandshakePeer::new(PeerRole::Initiator, &invite, &alice_id, &m_a).expect("a");
        let mallory_hs =
            HandshakePeer::new(PeerRole::Initiator, &invite, &mallory_id, &m_m).expect("m");
        let mb = alice_hs.mailbox_id.clone();

        let a_bundle = alice_hs.create_bundle().expect("a bundle");
        let m_bundle = mallory_hs.create_bundle().expect("m bundle");

        client
            .post_handshake(&mb, &a_bundle)
            .await
            .expect("first store ok");
        // Idempotent retry succeeds
        client
            .post_handshake(&mb, &a_bundle)
            .await
            .expect("idempotent ok");
        // Mallory overwrite fails with 409 Conflict!
        let hijack = client.post_handshake(&mb, &m_bundle).await;
        match hijack {
            Err(RelayError::HttpStatus { status: 409, .. }) => {}
            other => panic!("expected 409 Conflict on hijack, got {other:?}"),
        }

        // Exhaust rate limit (10 reqs/min) -> 429
        let mut saw_429 = false;
        for _ in 0..12 {
            if let Err(RelayError::HttpStatus { status: 429, .. }) =
                client.get_handshake(&mb, PeerRole::Responder, 0.0).await
            {
                saw_429 = true;
                break;
            }
        }
        assert!(
            saw_429,
            "expected 429 Too Many Requests when rate limit exceeded"
        );

        relay.shutdown().await;
    }
}
