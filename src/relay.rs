//! Async `tokio`/`axum` zero-knowledge blind mailbox relay and `rustls` client.
//!
//! Security properties:
//! - Blind relay sees ONLY opaque 32-hex mailbox IDs and ChaCha20-Poly1305 ciphertexts.
//! - Write-once handshake slots prevent third-party MITM slot hijacking (`409 Conflict`).
//! - Zero-OS-thread async long-polling via `tokio::sync::Notify` scales to tens of thousands
//!   of parked peers with bounded memory (`max_mailboxes`, `max_frames_per_mailbox`, TTL).
//! - Per-IP sliding-window rate limiting (`429 Too Many Requests`) and 256 KiB body cap.
//! - `RelayClient` enforces `http://` / `https://` scheme validation and disables redirects.

use crate::crypto::{HandshakeBundle, PeerRole, WireEnvelope, PROTOCOL_VERSION};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Notify};
use url::Url;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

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
    /// Explicit allowlist of downstream exit relay base URLs (`http(s)://host:port`) permitted for
    /// 2-hop X25519 onion forwarding (`POST /v1/forward`). Empty list disables forwarding (SSRF-safe).
    pub allow_forward_urls: Vec<String>,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            max_mailboxes: DEFAULT_MAX_MAILBOXES,
            max_frames_per_mailbox: DEFAULT_MAX_FRAMES_PER_MAILBOX,
            ttl: Duration::from_secs(DEFAULT_TTL_SECS),
            rate_limit_per_min: DEFAULT_RATE_LIMIT_PER_MIN,
            allow_forward_urls: Vec::new(),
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

/// In-memory zero-knowledge blind mailbox store with bounded memory, async notifications,
/// and ephemeral X25519 onion-hop forwarding keypair.
pub struct BlindRelayStore {
    config: RelayConfig,
    onion_secret: X25519StaticSecret,
    onion_pub_hex: String,
    forward_http: reqwest::Client,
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
        let onion_secret = X25519StaticSecret::random_from_rng(OsRng);
        let onion_pub_hex = hex::encode(X25519PublicKey::from(&onion_secret).to_bytes());
        let forward_http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(38))
            .user_agent(format!("pactwire-relay/{}", crate::VERSION))
            .build()
            .expect("reqwest client");
        Self {
            config,
            onion_secret,
            onion_pub_hex,
            forward_http,
            inner: Mutex::new(RelayInner {
                mailboxes: HashMap::new(),
                rate_windows: HashMap::new(),
            }),
        }
    }

    pub fn onion_pub_hex(&self) -> &str {
        &self.onion_pub_hex
    }

    fn is_forward_target_allowed(&self, target_base_url: &str) -> bool {
        let norm = target_base_url.trim().trim_end_matches('/');
        self.config
            .allow_forward_urls
            .iter()
            .any(|allowed| allowed.trim().trim_end_matches('/') == norm)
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
                    f.id > after_id && direction.is_none_or(|dir| f.envelope.direction == dir)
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnionForwardEnvelope {
    pub client_eph_pub_hex: String,
    pub nonce_hex: String,
    pub ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnionForwardResponse {
    pub nonce_hex: String,
    pub ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OnionInnerRequest {
    target_base_url: String,
    method: String,
    path_and_query: String,
    body: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OnionInnerResponse {
    status: u16,
    body: Value,
}

type OnionKey = Zeroizing<[u8; 32]>;
type OnionKeyPair = (OnionKey, OnionKey);

fn derive_onion_keys(
    dh_shared: &[u8; 32],
    entry_pub_hex: &str,
    client_eph_pub_hex: &str,
) -> Result<OnionKeyPair, RelayError> {
    let salt = format!("{PROTOCOL_VERSION}|onion|{entry_pub_hex}|{client_eph_pub_hex}");
    let hk = Hkdf::<Sha256>::new(Some(salt.as_bytes()), dh_shared);
    let mut out = Zeroizing::new([0u8; 64]);
    hk.expand(b"onion-hop-keys", &mut *out)
        .map_err(|_| RelayError::InvalidResponse("onion HKDF failed".into()))?;
    let mut req_k = Zeroizing::new([0u8; 32]);
    let mut resp_k = Zeroizing::new([0u8; 32]);
    req_k.copy_from_slice(&out[0..32]);
    resp_k.copy_from_slice(&out[32..64]);
    Ok((req_k, resp_k))
}

async fn healthz_handler(State(store): State<Arc<BlindRelayStore>>) -> impl IntoResponse {
    let stats = store.stats();
    Json(json!({
        "status": "ok",
        "version": crate::VERSION,
        "mailboxes": stats.mailboxes,
        "frames": stats.frames,
        "zero_knowledge": true,
        "onion_pub_hex": store.onion_pub_hex(),
        "onion_forwarding_enabled": !store.config.allow_forward_urls.is_empty(),
    }))
}

async fn onion_forward_handler(
    State(store): State<Arc<BlindRelayStore>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(env): Json<OnionForwardEnvelope>,
) -> Response {
    if !store.check_rate_limit(addr.ip()) {
        return json_error(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
    }
    if store.config.allow_forward_urls.is_empty() {
        return json_error(
            StatusCode::FORBIDDEN,
            "onion forwarding disabled on this relay",
        );
    }
    let Ok(client_pub_vec) = hex::decode(&env.client_eph_pub_hex) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid client_eph_pub_hex");
    };
    let Ok(client_pub_arr): Result<[u8; 32], _> = client_pub_vec.try_into() else {
        return json_error(StatusCode::BAD_REQUEST, "client_eph_pub must be 32 bytes");
    };
    let Ok(nonce_vec) = hex::decode(&env.nonce_hex) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid nonce_hex");
    };
    let Ok(nonce_arr): Result<[u8; 12], _> = nonce_vec.try_into() else {
        return json_error(StatusCode::BAD_REQUEST, "nonce must be 12 bytes");
    };
    let Ok(ct) = B64.decode(env.ciphertext_b64.as_bytes()) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid ciphertext_b64");
    };

    let client_pk = X25519PublicKey::from(client_pub_arr);
    let dh = Zeroizing::new(store.onion_secret.diffie_hellman(&client_pk).to_bytes());
    if dh.iter().all(|&b| b == 0) {
        return json_error(StatusCode::BAD_REQUEST, "weak onion shared secret");
    }
    let Ok((req_k, resp_k)) =
        derive_onion_keys(&dh, store.onion_pub_hex(), &env.client_eph_pub_hex)
    else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "onion key error");
    };

    let req_aad = format!(
        "{PROTOCOL_VERSION}|onion-req|{}|{}",
        store.onion_pub_hex(),
        env.client_eph_pub_hex
    );
    let Ok(pt) = ChaCha20Poly1305::new(Key::from_slice(&*req_k)).decrypt(
        Nonce::from_slice(&nonce_arr),
        Payload {
            msg: &ct,
            aad: req_aad.as_bytes(),
        },
    ) else {
        return json_error(StatusCode::BAD_REQUEST, "onion AEAD authentication failed");
    };
    let Ok(inner): Result<OnionInnerRequest, _> = serde_json::from_slice(&pt) else {
        return json_error(StatusCode::BAD_REQUEST, "malformed inner onion request");
    };

    // Strict SSRF allowlist & path validation!
    let target_norm = inner.target_base_url.trim().trim_end_matches('/');
    if !store.is_forward_target_allowed(target_norm) {
        return json_error(
            StatusCode::FORBIDDEN,
            "target_base_url is not in relay allow_forward_urls (SSRF blocked)",
        );
    }
    if !inner.path_and_query.starts_with("/v1/mailboxes/")
        || inner.path_and_query.contains("..")
        || inner.path_and_query.contains('@')
        || inner.path_and_query.contains("://")
    {
        return json_error(StatusCode::FORBIDDEN, "disallowed onion forward path");
    }

    let full_url = format!("{target_norm}{}", inner.path_and_query);
    let upstream_res = match inner.method.as_str() {
        "GET" => store.forward_http.get(&full_url).send().await,
        "POST" => {
            let mut rb = store.forward_http.post(&full_url);
            if let Some(body) = inner.body {
                rb = rb.json(&body);
            }
            rb.send().await
        }
        _ => return json_error(StatusCode::BAD_REQUEST, "unsupported method"),
    };

    let upstream = match upstream_res {
        Ok(r) => r,
        Err(e) => {
            return json_error(
                StatusCode::BAD_GATEWAY,
                &format!("upstream relay error: {e}"),
            );
        }
    };
    let status_u16 = upstream.status().as_u16();
    let body_text = upstream.text().await.unwrap_or_default();
    let body_json: Value = serde_json::from_str(&body_text).unwrap_or(Value::String(body_text));

    let resp_inner = OnionInnerResponse {
        status: status_u16,
        body: body_json,
    };
    let resp_pt = serde_json::to_vec(&resp_inner).unwrap_or_default();
    let mut resp_nonce = [0u8; 12];
    OsRng.fill_bytes(&mut resp_nonce);
    let resp_aad = format!(
        "{PROTOCOL_VERSION}|onion-resp|{}|{}",
        store.onion_pub_hex(),
        env.client_eph_pub_hex
    );
    let Ok(resp_ct) = ChaCha20Poly1305::new(Key::from_slice(&*resp_k)).encrypt(
        Nonce::from_slice(&resp_nonce),
        Payload {
            msg: &resp_pt,
            aad: resp_aad.as_bytes(),
        },
    ) else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "onion encrypt error");
    };

    (
        StatusCode::OK,
        Json(OnionForwardResponse {
            nonce_hex: hex::encode(resp_nonce),
            ciphertext_b64: B64.encode(resp_ct),
        }),
    )
        .into_response()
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
        .route("/v1/forward", post(onion_forward_handler))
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

/// Hardened async HTTP client (`rustls-tls`, no redirects, fail-closed `http`/`https` validation)
/// with optional 2-hop X25519 onion routing (`with_entry_hop`) and direct-P2P fallback.
#[derive(Clone)]
pub struct RelayClient {
    base_url: String,
    entry_hop_url: Option<String>,
    entry_onion_pub_hex: Arc<Mutex<Option<String>>>,
    http: reqwest::Client,
}

fn validate_http_url(raw: &str) -> Result<String, RelayError> {
    let parsed = Url::parse(raw.trim()).map_err(|e| RelayError::InvalidUrl(e.to_string()))?;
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
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

impl RelayClient {
    pub fn new(base_url: &str) -> Result<Self, RelayError> {
        let normalized = validate_http_url(base_url)?;
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(40))
            .user_agent(format!("pactwire/{}", crate::VERSION))
            .build()?;
        Ok(Self {
            base_url: normalized,
            entry_hop_url: None,
            entry_onion_pub_hex: Arc::new(Mutex::new(None)),
            http,
        })
    }

    /// Create a 2-hop onion-routed client: every request is sealed with a fresh ephemeral X25519
    /// key to `entry_hop_url` and forwarded blindly to `exit_base_url`.
    pub fn with_entry_hop(exit_base_url: &str, entry_hop_url: &str) -> Result<Self, RelayError> {
        let mut client = Self::new(exit_base_url)?;
        client.entry_hop_url = Some(validate_http_url(entry_hop_url)?);
        Ok(client)
    }

    /// Attempt direct peer-to-peer connection (`direct_url`) first; automatically fall back to
    /// `fallback_relay_url` if the direct peer is unreachable behind a strict symmetric NAT.
    pub async fn connect_direct_or_fallback(
        direct_url: &str,
        fallback_relay_url: &str,
    ) -> Result<(Self, bool), RelayError> {
        if let Ok(direct) = Self::new(direct_url) {
            let probe = tokio::time::timeout(Duration::from_millis(800), direct.healthz()).await;
            if matches!(probe, Ok(Ok(_))) {
                return Ok((direct, true));
            }
        }
        Ok((Self::new(fallback_relay_url)?, false))
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn entry_hop_url(&self) -> Option<&str> {
        self.entry_hop_url.as_deref()
    }

    async fn resolve_entry_onion_pub(&self, entry_url: &str) -> Result<String, RelayError> {
        if let Some(cached) = self
            .entry_onion_pub_hex
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return Ok(cached);
        }
        let resp = self.http.get(format!("{entry_url}/healthz")).send().await?;
        if !resp.status().is_success() {
            return Err(RelayError::HttpStatus {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let val: Value = resp.json().await?;
        let pub_hex = val
            .get("onion_pub_hex")
            .and_then(Value::as_str)
            .ok_or_else(|| RelayError::InvalidResponse("entry relay missing onion_pub_hex".into()))?
            .to_string();
        *self
            .entry_onion_pub_hex
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(pub_hex.clone());
        Ok(pub_hex)
    }

    /// Send an HTTP request either directly or sealed inside a fresh single-use X25519 onion hop.
    async fn send_json_request(
        &self,
        method: &str,
        path_and_query: &str,
        body: Option<Value>,
    ) -> Result<Value, RelayError> {
        if let Some(entry_url) = self.entry_hop_url.as_deref() {
            let entry_pub_hex = self.resolve_entry_onion_pub(entry_url).await?;
            let entry_pub_arr: [u8; 32] = hex::decode(&entry_pub_hex)
                .map_err(|_| RelayError::InvalidResponse("invalid entry onion_pub_hex".into()))?
                .try_into()
                .map_err(|_| RelayError::InvalidResponse("entry onion_pub != 32B".into()))?;
            let client_sec = X25519StaticSecret::random_from_rng(OsRng);
            let client_pub_hex = hex::encode(X25519PublicKey::from(&client_sec).to_bytes());
            let dh = Zeroizing::new(
                client_sec
                    .diffie_hellman(&X25519PublicKey::from(entry_pub_arr))
                    .to_bytes(),
            );
            drop(client_sec);
            let (req_k, resp_k) = derive_onion_keys(&dh, &entry_pub_hex, &client_pub_hex)?;

            let inner = OnionInnerRequest {
                target_base_url: self.base_url.clone(),
                method: method.to_string(),
                path_and_query: path_and_query.to_string(),
                body,
            };
            let pt = serde_json::to_vec(&inner)
                .map_err(|e| RelayError::InvalidResponse(e.to_string()))?;
            let mut req_nonce = [0u8; 12];
            OsRng.fill_bytes(&mut req_nonce);
            let req_aad = format!("{PROTOCOL_VERSION}|onion-req|{entry_pub_hex}|{client_pub_hex}");
            let ct = ChaCha20Poly1305::new(Key::from_slice(&*req_k))
                .encrypt(
                    Nonce::from_slice(&req_nonce),
                    Payload {
                        msg: &pt,
                        aad: req_aad.as_bytes(),
                    },
                )
                .map_err(|_| RelayError::InvalidResponse("onion encrypt failed".into()))?;

            let env = OnionForwardEnvelope {
                client_eph_pub_hex: client_pub_hex.clone(),
                nonce_hex: hex::encode(req_nonce),
                ciphertext_b64: B64.encode(ct),
            };
            let resp = self
                .http
                .post(format!("{entry_url}/v1/forward"))
                .json(&env)
                .send()
                .await?;
            let status = resp.status();
            if !status.is_success() {
                return Err(RelayError::HttpStatus {
                    status: status.as_u16(),
                    body: resp.text().await.unwrap_or_default(),
                });
            }
            let wrapped: OnionForwardResponse = resp.json().await?;
            let resp_nonce: [u8; 12] = hex::decode(&wrapped.nonce_hex)
                .map_err(|_| RelayError::InvalidResponse("invalid onion resp nonce".into()))?
                .try_into()
                .map_err(|_| RelayError::InvalidResponse("onion resp nonce != 12B".into()))?;
            let resp_ct = B64
                .decode(wrapped.ciphertext_b64.as_bytes())
                .map_err(|_| RelayError::InvalidResponse("invalid onion resp b64".into()))?;
            let resp_aad =
                format!("{PROTOCOL_VERSION}|onion-resp|{entry_pub_hex}|{client_pub_hex}");
            let resp_pt = ChaCha20Poly1305::new(Key::from_slice(&*resp_k))
                .decrypt(
                    Nonce::from_slice(&resp_nonce),
                    Payload {
                        msg: &resp_ct,
                        aad: resp_aad.as_bytes(),
                    },
                )
                .map_err(|_| RelayError::InvalidResponse("onion response AEAD failed".into()))?;
            let inner_resp: OnionInnerResponse = serde_json::from_slice(&resp_pt)
                .map_err(|e| RelayError::InvalidResponse(e.to_string()))?;
            if !(200..300).contains(&inner_resp.status) {
                return Err(RelayError::HttpStatus {
                    status: inner_resp.status,
                    body: inner_resp.body.to_string(),
                });
            }
            return Ok(inner_resp.body);
        }

        let url = format!("{}{}", self.base_url, path_and_query);
        let resp = match method {
            "GET" => self.http.get(&url).send().await?,
            "POST" => {
                let mut rb = self.http.post(&url);
                if let Some(b) = body {
                    rb = rb.json(&b);
                }
                rb.send().await?
            }
            other => return Err(RelayError::InvalidUrl(format!("bad method {other}"))),
        };
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(RelayError::HttpStatus {
                status: status.as_u16(),
                body: text,
            });
        }
        Ok(resp.json::<Value>().await?)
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
        let body =
            serde_json::to_value(bundle).map_err(|e| RelayError::InvalidResponse(e.to_string()))?;
        let _ = self
            .send_json_request(
                "POST",
                &format!("/v1/mailboxes/{mailbox_id}/handshake"),
                Some(body),
            )
            .await?;
        Ok(())
    }

    pub async fn get_handshake(
        &self,
        mailbox_id: &str,
        role: PeerRole,
        wait_secs: f64,
    ) -> Result<Option<HandshakeBundle>, RelayError> {
        let wait = wait_secs.clamp(0.0, MAX_LONG_POLL_SECS);
        let path = format!(
            "/v1/mailboxes/{mailbox_id}/handshake/{}?wait={wait:.2}",
            role.as_str()
        );
        let val = self.send_json_request("GET", &path, None).await?;
        let parsed: HandshakePollResponse =
            serde_json::from_value(val).map_err(|e| RelayError::InvalidResponse(e.to_string()))?;
        Ok(if parsed.ready { parsed.bundle } else { None })
    }

    pub async fn post_frame(
        &self,
        mailbox_id: &str,
        envelope: &WireEnvelope,
    ) -> Result<u64, RelayError> {
        let body = serde_json::to_value(envelope)
            .map_err(|e| RelayError::InvalidResponse(e.to_string()))?;
        let val = self
            .send_json_request(
                "POST",
                &format!("/v1/mailboxes/{mailbox_id}/frames"),
                Some(body),
            )
            .await?;
        val.get("id")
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
        let mut path = format!("/v1/mailboxes/{mailbox_id}/frames?after={after_id}&wait={wait:.2}");
        if let Some(dir) = direction {
            path.push_str(&format!("&direction={dir}"));
        }
        let val = self.send_json_request("GET", &path, None).await?;
        let parsed: FramesPollResponse =
            serde_json::from_value(val).map_err(|e| RelayError::InvalidResponse(e.to_string()))?;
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

    #[tokio::test]
    async fn two_hop_onion_relay_separates_metadata_blocks_ssrf_and_supports_direct_fallback() {
        let exit_relay = RelayServerHandle::spawn("127.0.0.1", 0, RelayConfig::default())
            .await
            .expect("exit");
        let entry_relay = RelayServerHandle::spawn(
            "127.0.0.1",
            0,
            RelayConfig {
                allow_forward_urls: vec![exit_relay.url()],
                ..RelayConfig::default()
            },
        )
        .await
        .expect("entry");

        let alice_onion =
            RelayClient::with_entry_hop(&exit_relay.url(), &entry_relay.url()).expect("onion");
        let bob_direct = RelayClient::new(&exit_relay.url()).expect("bob");

        let invite = generate_invite_code();
        let id_a = IdentityKeypair::generate();
        let id_b = IdentityKeypair::generate();
        let ma = sha256_hex(b"onion-a");
        let mb_hash = sha256_hex(b"onion-b");

        let mut hs_a = HandshakePeer::new(PeerRole::Initiator, &invite, &id_a, &ma).unwrap();
        let mut hs_b = HandshakePeer::new(PeerRole::Responder, &invite, &id_b, &mb_hash).unwrap();
        let mb = hs_a.mailbox_id.clone();

        // Alice posts via 2-hop X25519 onion hop; Bob joins on exit!
        alice_onion
            .post_handshake(&mb, &hs_a.create_bundle().unwrap())
            .await
            .expect("onion post hs");
        bob_direct
            .post_handshake(&mb, &hs_b.create_bundle().unwrap())
            .await
            .expect("bob post hs");

        let a_got_b = alice_onion
            .get_handshake(&mb, PeerRole::Responder, 2.0)
            .await
            .expect("onion get hs")
            .expect("ready");
        let b_got_a = bob_direct
            .get_handshake(&mb, PeerRole::Initiator, 2.0)
            .await
            .expect("bob get hs")
            .expect("ready");

        let mut ch_a = hs_a.complete(&a_got_b).unwrap();
        let mut ch_b = hs_b.complete(&b_got_a).unwrap();
        assert_eq!(ch_a.sas_phrase, ch_b.sas_phrase);

        let f1 = ch_a
            .encrypt_frame("OFFER", &json!({"secret": "TWO_HOP_ONION_OK"}))
            .unwrap();
        alice_onion
            .post_frame(&mb, &f1)
            .await
            .expect("onion post frame");
        let frames = bob_direct
            .get_frames(&mb, 0, Some(DIR_INIT_TO_RESP), 2.0)
            .await
            .expect("get");
        assert_eq!(
            ch_b.decrypt_frame(&frames[0].envelope).unwrap()["secret"],
            "TWO_HOP_ONION_OK"
        );

        // Entry relay NEVER stores any mailboxes or frames!
        assert_eq!(entry_relay.store().stats().mailboxes, 0);
        assert_eq!(entry_relay.store().stats().frames, 0);
        assert!(entry_relay.store().dump_raw_wire_bytes().is_empty());

        // ATK-17 Anti-SSRF: sealed onion request to unallowlisted AWS IMDS host MUST return 403!
        let ssrf_client =
            RelayClient::with_entry_hop("http://169.254.169.254", &entry_relay.url()).unwrap();
        let ssrf_res = ssrf_client
            .get_handshake(&mb, PeerRole::Initiator, 0.0)
            .await;
        assert!(
            matches!(ssrf_res, Err(RelayError::HttpStatus { status: 403, .. })),
            "expected 403 SSRF block, got {ssrf_res:?}"
        );

        // Direct-or-fallback probe: reachable direct URL picks direct=true; unreachable falls back!
        let (_c_direct, used_direct) =
            RelayClient::connect_direct_or_fallback(&exit_relay.url(), &entry_relay.url())
                .await
                .expect("direct probe");
        assert!(used_direct);

        let (c_fb, used_direct_2) =
            RelayClient::connect_direct_or_fallback("http://127.0.0.1:1", &exit_relay.url())
                .await
                .expect("fallback probe");
        assert!(!used_direct_2);
        assert_eq!(c_fb.base_url(), exit_relay.url());

        entry_relay.shutdown().await;
        exit_relay.shutdown().await;
    }
}
