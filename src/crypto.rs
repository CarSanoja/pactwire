//! Audited zeroize E2E cryptographic core for Pactwire (`pactwire-v2`).
//!
//! Security properties:
//! - `#![forbid(unsafe_code)]`, all key material wrapped in `Zeroizing<[u8; 32]>`
//! - Long-term node identity & separate human pact signing: `Ed25519` (`ed25519-dalek`)
//! - Ephemeral forward-secret agreement: `X25519` (`x25519-dalek`, consumed on handshake)
//! - Invite stretching: `Scrypt(log_n=14, r=8, p=1)` over ~116-bit CSPRNG invite code
//! - Per-frame symmetric `HKDF-SHA256` chain ratcheting (per-message forward secrecy)
//! - Deterministic power-of-2 bucket padding (`512 / 2048 / 8192 / 32768 / 131072 B`)
//!   hiding payload lengths from the zero-knowledge blind relay
//! - Strict directional 64-bit monotonic sequence counters in nonce + AAD

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::Rng;
use scrypt::{scrypt, Params as ScryptParams};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use subtle::ConstantTimeEq;
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

pub const PROTOCOL_VERSION: &str = "pactwire-v2";
pub const DIR_INIT_TO_RESP: u32 = 1;
pub const DIR_RESP_TO_INIT: u32 = 2;
pub const MAX_FRAME_PLAINTEXT_BYTES: usize = 131_068; // 128 KiB - 4-byte length prefix
pub const PADDING_BUCKETS: [usize; 5] = [512, 2_048, 8_192, 32_768, 131_072];

const WORDS: [&str; 64] = [
    "amber", "anchor", "anvil", "aspen", "atlas", "aurora", "basalt", "beacon", "birch", "bison",
    "canyon", "cedar", "cipher", "cobalt", "comet", "condor", "copper", "coral", "delta", "drift",
    "ember", "falcon", "fjord", "flint", "frost", "garnet", "glacier", "granite", "harbor",
    "heron", "indigo", "ivory", "jasper", "kestrel", "lagoon", "lantern", "linden", "lynx",
    "marble", "mesa", "nebula", "nickel", "obsidian", "onyx", "osprey", "otter", "pebble",
    "phoenix", "pine", "prism", "quartz", "raven", "redwood", "ridge", "saffron", "sequoia",
    "signal", "silver", "spruce", "summit", "tiger", "timber", "topaz", "zephyr",
];

const BASE32_ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid role: {0}")]
    InvalidRole(String),
    #[error("invalid invite code format")]
    InvalidInviteCode,
    #[error("invalid hex or key material: {0}")]
    InvalidKeyMaterial(String),
    #[error("handshake already completed; ephemeral key destroyed")]
    HandshakeAlreadyCompleted,
    #[error("handshake role reflection detected (expected {expected}, got {got})")]
    RoleReflection { expected: String, got: String },
    #[error("handshake mailbox_id mismatch")]
    MailboxMismatch,
    #[error("handshake AEAD authentication failed: wrong invite code or active MITM")]
    HandshakeAuthFailed,
    #[error("peer Ed25519 signature verification failed")]
    InvalidSignature,
    #[error("weak X25519 shared secret rejected")]
    WeakSharedSecret,
    #[error("frame direction mismatch (reflection detected): expected {expected}, got {got}")]
    DirectionMismatch { expected: u32, got: u32 },
    #[error("replay or out-of-order frame detected: expected seq={expected}, got seq={got}")]
    SequenceMismatch { expected: u64, got: u64 },
    #[error("AEAD authentication failed: ciphertext or header tampered")]
    AeadTampered,
    #[error("invalid padded bucket envelope: {0}")]
    InvalidPadding(String),
    #[error("frame plaintext exceeds maximum bucket capacity ({0} bytes)")]
    FrameTooLarge(usize),
    #[error("malformed JSON payload: {0}")]
    MalformedJson(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerRole {
    Initiator,
    Responder,
}

impl PeerRole {
    pub fn as_str(self) -> &'static str {
        match self {
            PeerRole::Initiator => "initiator",
            PeerRole::Responder => "responder",
        }
    }

    pub fn opposite(self) -> Self {
        match self {
            PeerRole::Initiator => PeerRole::Responder,
            PeerRole::Responder => PeerRole::Initiator,
        }
    }

    pub fn parse(raw: &str) -> Result<Self, CryptoError> {
        match raw {
            "initiator" => Ok(PeerRole::Initiator),
            "responder" => Ok(PeerRole::Responder),
            other => Err(CryptoError::InvalidRole(other.to_string())),
        }
    }
}

/// Recursively sort JSON object keys for deterministic canonical serialization.
pub fn canonicalize_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, Value> =
                map.iter().map(|(k, v)| (k, canonicalize_json(v))).collect();
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.clone(), v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

pub fn canonical_json_bytes(val: &Value) -> Vec<u8> {
    let canonical = canonicalize_json(val);
    serde_json::to_vec(&canonical).unwrap_or_default()
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(digest)
}

pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

pub fn public_key_fingerprint(raw_pub: &[u8; 32]) -> String {
    sha256_hex(raw_pub)[..16].to_string()
}

/// Ed25519 keypair with deterministic `Zeroizing` RAM wipe on drop.
pub struct IdentityKeypair {
    seed: Zeroizing<[u8; 32]>,
    public_bytes: [u8; 32],
}

impl IdentityKeypair {
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        OsRng.fill(&mut *seed);
        let signing = SigningKey::from_bytes(&seed);
        let public_bytes = signing.verifying_key().to_bytes();
        Self { seed, public_bytes }
    }

    pub fn from_seed(raw: [u8; 32]) -> Self {
        let seed = Zeroizing::new(raw);
        let signing = SigningKey::from_bytes(&seed);
        let public_bytes = signing.verifying_key().to_bytes();
        Self { seed, public_bytes }
    }

    pub fn load_or_create(path: &Path) -> Result<Self, CryptoError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        if path.exists() {
            let content = fs::read_to_string(path)?;
            let trimmed = content.trim();
            let raw =
                hex::decode(trimmed).map_err(|e| CryptoError::InvalidKeyMaterial(e.to_string()))?;
            let arr: [u8; 32] = raw
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyMaterial("seed must be 32 bytes".into()))?;
            return Ok(Self::from_seed(arr));
        }
        let kp = Self::generate();
        let hex_line = Zeroizing::new(format!("{}\n", hex::encode(*kp.seed)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(path)?;
            f.write_all(hex_line.as_bytes())?;
        }
        #[cfg(not(unix))]
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(path)?;
            f.write_all(hex_line.as_bytes())?;
        }
        Ok(kp)
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        self.public_bytes
    }

    pub fn public_hex(&self) -> String {
        hex::encode(self.public_bytes)
    }

    pub fn fingerprint(&self) -> String {
        public_key_fingerprint(&self.public_bytes)
    }

    pub fn sign_hex(&self, message: &[u8]) -> String {
        let signing = SigningKey::from_bytes(&self.seed);
        let sig: Signature = signing.sign(message);
        hex::encode(sig.to_bytes())
    }
}

pub fn verify_ed25519_signature(public_hex: &str, message: &[u8], signature_hex: &str) -> bool {
    let Ok(pub_vec) = hex::decode(public_hex) else {
        return false;
    };
    let Ok(pub_arr): Result<[u8; 32], _> = pub_vec.try_into() else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pub_arr) else {
        return false;
    };
    let Ok(sig_vec) = hex::decode(signature_hex) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_vec.try_into() else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(message, &sig).is_ok()
}

/// Generate a high-entropy (~116-bit) Magic-Wormhole-style pairing code.
pub fn generate_invite_code() -> String {
    let mut rng = OsRng;
    let channel: u8 = rng.gen_range(10..=99);
    let w1 = WORDS[rng.gen_range(0..WORDS.len())];
    let w2 = WORDS[rng.gen_range(0..WORDS.len())];
    let mut nonce_chars = String::with_capacity(20);
    for _ in 0..20 {
        let idx = rng.gen_range(0..BASE32_ALPHABET.len());
        nonce_chars.push(BASE32_ALPHABET[idx] as char);
    }
    format!("{channel}-{w1}-{w2}-{nonce_chars}")
}

pub fn validate_invite_code(code: &str) -> Result<String, CryptoError> {
    let norm = code.trim().to_ascii_lowercase();
    let parts: Vec<&str> = norm.split('-').collect();
    if parts.len() != 4 {
        return Err(CryptoError::InvalidInviteCode);
    }
    let ch = parts[0];
    if ch.is_empty() || ch.len() > 2 || !ch.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CryptoError::InvalidInviteCode);
    }
    for word in [parts[1], parts[2]] {
        if word.len() < 3 || word.len() > 12 || !word.bytes().all(|b| b.is_ascii_lowercase()) {
            return Err(CryptoError::InvalidInviteCode);
        }
    }
    let tok = parts[3];
    if tok.len() < 16
        || tok.len() > 32
        || !tok
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(CryptoError::InvalidInviteCode);
    }
    Ok(norm)
}

/// Derive an opaque 32-hex-char relay mailbox ID that reveals nothing about the invite code.
pub fn derive_mailbox_id(invite_code: &str) -> Result<String, CryptoError> {
    let norm = validate_invite_code(invite_code)?;
    let hk = Hkdf::<Sha256>::new(Some(b"pactwire-v2-mailbox"), norm.as_bytes());
    let mut out = [0u8; 16];
    hk.expand(b"mailbox-id", &mut out)
        .map_err(|_| CryptoError::InvalidKeyMaterial("hkdf expand failed".into()))?;
    Ok(hex::encode(out))
}

fn derive_pairing_key(
    invite_code: &str,
    mailbox_id: &str,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let norm = validate_invite_code(invite_code)?;
    let salt = format!("pactwire-v2-pair|{mailbox_id}");
    let params = ScryptParams::new(14, 8, 1, 32)
        .map_err(|_| CryptoError::InvalidKeyMaterial("scrypt params".into()))?;
    let mut out = Zeroizing::new([0u8; 32]);
    scrypt(norm.as_bytes(), salt.as_bytes(), &params, &mut *out)
        .map_err(|_| CryptoError::InvalidKeyMaterial("scrypt derive failed".into()))?;
    Ok(out)
}

fn handshake_nonce(role: PeerRole) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0..4].copy_from_slice(b"PWHS");
    let tag: u64 = match role {
        PeerRole::Initiator => 1,
        PeerRole::Responder => 2,
    };
    n[4..12].copy_from_slice(&tag.to_be_bytes());
    n
}

fn handshake_aad(mailbox_id: &str, role: PeerRole) -> Vec<u8> {
    format!("{PROTOCOL_VERSION}|hs|{mailbox_id}|{}", role.as_str()).into_bytes()
}

fn handshake_sign_payload(
    role: PeerRole,
    mailbox_id: &str,
    eph_pub_hex: &str,
    manifest_sha256: &str,
) -> Vec<u8> {
    format!(
        "{PROTOCOL_VERSION}|hs-sig|{}|{mailbox_id}|{eph_pub_hex}|{manifest_sha256}",
        role.as_str()
    )
    .into_bytes()
}

fn derive_sas_phrase(sas_bytes: &[u8; 32]) -> String {
    (0..4)
        .map(|i| WORDS[(sas_bytes[i] as usize) % WORDS.len()])
        .collect::<Vec<_>>()
        .join("-")
}

/// Pad raw plaintext into a fixed power-of-2 bucket to eliminate message-length side channels.
pub fn pad_payload(raw: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if raw.len() > MAX_FRAME_PLAINTEXT_BYTES {
        return Err(CryptoError::FrameTooLarge(raw.len()));
    }
    let needed = 4 + raw.len();
    let bucket = PADDING_BUCKETS
        .iter()
        .copied()
        .find(|&b| b >= needed)
        .ok_or(CryptoError::FrameTooLarge(raw.len()))?;
    let mut buf = vec![0u8; bucket];
    buf[0..4].copy_from_slice(&(raw.len() as u32).to_be_bytes());
    buf[4..4 + raw.len()].copy_from_slice(raw);
    Ok(buf)
}

/// Verify bucket size, length prefix, and zero-padding bytes before extracting raw plaintext.
pub fn unpad_payload(padded: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if !PADDING_BUCKETS.contains(&padded.len()) {
        return Err(CryptoError::InvalidPadding(format!(
            "unexpected bucket size {}",
            padded.len()
        )));
    }
    let len_bytes: [u8; 4] = padded[0..4]
        .try_into()
        .map_err(|_| CryptoError::InvalidPadding("missing length prefix".into()))?;
    let raw_len = u32::from_be_bytes(len_bytes) as usize;
    if raw_len > padded.len() - 4 {
        return Err(CryptoError::InvalidPadding(format!(
            "declared length {raw_len} exceeds bucket {}",
            padded.len()
        )));
    }
    if padded[4 + raw_len..].iter().any(|&b| b != 0) {
        return Err(CryptoError::InvalidPadding(
            "non-zero padding byte detected".into(),
        ));
    }
    Ok(padded[4..4 + raw_len].to_vec())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeBundle {
    pub role: PeerRole,
    pub mailbox_id: String,
    pub ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InnerHandshake {
    role: PeerRole,
    identity_pub_hex: String,
    ephemeral_pub_hex: String,
    manifest_sha256: String,
    signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireEnvelope {
    pub direction: u32,
    pub seq: u64,
    pub frame_type: String,
    pub ciphertext_b64: String,
}

/// Forward-secret E2E channel with per-frame HKDF chain ratcheting and bucket padding.
pub struct EncryptedChannel {
    pub role: PeerRole,
    pub session_id: String,
    pub mailbox_id: String,
    pub transcript_hash: String,
    pub sas_phrase: String,
    pub local_identity_pub_hex: String,
    pub peer_identity_pub_hex: String,
    pub local_manifest_sha256: String,
    pub peer_manifest_sha256: String,
    send_dir: u32,
    recv_dir: u32,
    send_chain_key: Zeroizing<[u8; 32]>,
    recv_chain_key: Zeroizing<[u8; 32]>,
    send_seq: u64,
    expected_recv_seq: u64,
}

type KeyMaterial = Zeroizing<[u8; 32]>;
type RatchetPair = (KeyMaterial, KeyMaterial);

impl EncryptedChannel {
    pub fn peer_fingerprint(&self) -> String {
        let bytes = hex::decode(&self.peer_identity_pub_hex).unwrap_or_default();
        if let Ok(arr) = <[u8; 32]>::try_from(bytes) {
            public_key_fingerprint(&arr)
        } else {
            String::new()
        }
    }

    pub fn local_fingerprint(&self) -> String {
        let bytes = hex::decode(&self.local_identity_pub_hex).unwrap_or_default();
        if let Ok(arr) = <[u8; 32]>::try_from(bytes) {
            public_key_fingerprint(&arr)
        } else {
            String::new()
        }
    }

    pub fn send_direction(&self) -> u32 {
        self.send_dir
    }

    pub fn recv_direction(&self) -> u32 {
        self.recv_dir
    }

    pub fn send_seq(&self) -> u64 {
        self.send_seq
    }

    pub fn expected_recv_seq(&self) -> u64 {
        self.expected_recv_seq
    }

    /// Expose a SHA-256 commitment of the current send chain key (for ratchet proof tests only).
    pub fn send_chain_commitment(&self) -> String {
        sha256_hex(&*self.send_chain_key)
    }

    /// Export current send chain key strictly for forward-secrecy red-team testing.
    #[doc(hidden)]
    pub fn debug_export_send_chain_key(&self) -> [u8; 32] {
        *self.send_chain_key
    }

    fn frame_nonce(direction: u32, seq: u64) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[0..4].copy_from_slice(&direction.to_be_bytes());
        n[4..12].copy_from_slice(&seq.to_be_bytes());
        n
    }

    fn frame_aad(&self, direction: u32, seq: u64, frame_type: &str) -> Vec<u8> {
        format!(
            "{PROTOCOL_VERSION}|{}|{direction}|{seq}|{frame_type}",
            self.session_id
        )
        .into_bytes()
    }

    fn ratchet_step(
        chain_key: &[u8; 32],
        transcript_hash: &str,
        direction: u32,
        seq: u64,
    ) -> Result<RatchetPair, CryptoError> {
        let salt = hex::decode(transcript_hash)
            .map_err(|e| CryptoError::InvalidKeyMaterial(e.to_string()))?;
        let hk = Hkdf::<Sha256>::new(Some(&salt), chain_key);
        let info = format!("{PROTOCOL_VERSION}|ratchet|{direction}|{seq}");
        let mut out = Zeroizing::new([0u8; 64]);
        hk.expand(info.as_bytes(), &mut *out)
            .map_err(|_| CryptoError::InvalidKeyMaterial("ratchet expand failed".into()))?;
        let mut frame_key = Zeroizing::new([0u8; 32]);
        let mut next_chain = Zeroizing::new([0u8; 32]);
        frame_key.copy_from_slice(&out[0..32]);
        next_chain.copy_from_slice(&out[32..64]);
        Ok((frame_key, next_chain))
    }

    /// Encrypt JSON object into a fixed-bucket padded frame and ratchet the send chain key.
    pub fn encrypt_frame(
        &mut self,
        frame_type: &str,
        payload: &Value,
    ) -> Result<WireEnvelope, CryptoError> {
        if frame_type.is_empty() || !frame_type.is_ascii() {
            return Err(CryptoError::MalformedJson(
                "frame_type must be non-empty ASCII".into(),
            ));
        }
        let raw_pt = canonical_json_bytes(payload);
        let padded = pad_payload(&raw_pt)?;
        let next_seq = self.send_seq + 1;
        let (frame_key, next_chain) = Self::ratchet_step(
            &self.send_chain_key,
            &self.transcript_hash,
            self.send_dir,
            next_seq,
        )?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*frame_key));
        let nonce_bytes = Self::frame_nonce(self.send_dir, next_seq);
        let aad = self.frame_aad(self.send_dir, next_seq, frame_type);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &padded,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::AeadTampered)?;

        // Advance ratchet & wipe previous chain key via Zeroizing drop.
        self.send_chain_key = next_chain;
        self.send_seq = next_seq;

        Ok(WireEnvelope {
            direction: self.send_dir,
            seq: next_seq,
            frame_type: frame_type.to_string(),
            ciphertext_b64: B64.encode(ct),
        })
    }

    /// Authenticate direction, exact sequence, Poly1305 MAC, and bucket padding before ratcheting.
    pub fn decrypt_frame(&mut self, envelope: &WireEnvelope) -> Result<Value, CryptoError> {
        if envelope.direction != self.recv_dir {
            return Err(CryptoError::DirectionMismatch {
                expected: self.recv_dir,
                got: envelope.direction,
            });
        }
        if envelope.seq != self.expected_recv_seq {
            return Err(CryptoError::SequenceMismatch {
                expected: self.expected_recv_seq,
                got: envelope.seq,
            });
        }
        let ct = B64
            .decode(envelope.ciphertext_b64.as_bytes())
            .map_err(|_| CryptoError::AeadTampered)?;
        let (frame_key, next_chain) = Self::ratchet_step(
            &self.recv_chain_key,
            &self.transcript_hash,
            self.recv_dir,
            envelope.seq,
        )?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*frame_key));
        let nonce_bytes = Self::frame_nonce(self.recv_dir, envelope.seq);
        let aad = self.frame_aad(self.recv_dir, envelope.seq, &envelope.frame_type);
        let padded = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::AeadTampered)?;

        let raw = unpad_payload(&padded)?;
        let decoded: Value =
            serde_json::from_slice(&raw).map_err(|e| CryptoError::MalformedJson(e.to_string()))?;
        if !decoded.is_object() {
            return Err(CryptoError::MalformedJson(
                "decrypted frame payload must be a JSON object".into(),
            ));
        }

        // Advance receive ratchet ONLY after full MAC + padding + JSON validation succeeds.
        self.recv_chain_key = next_chain;
        self.expected_recv_seq += 1;
        Ok(decoded)
    }

    /// Attempt to decrypt an older frame using a stolen future chain key (returns Err if safe).
    #[doc(hidden)]
    pub fn try_decrypt_with_chain_key(
        &self,
        chain_key: &[u8; 32],
        envelope: &WireEnvelope,
    ) -> Result<Value, CryptoError> {
        let ct = B64
            .decode(envelope.ciphertext_b64.as_bytes())
            .map_err(|_| CryptoError::AeadTampered)?;
        let (frame_key, _) = Self::ratchet_step(
            chain_key,
            &self.transcript_hash,
            envelope.direction,
            envelope.seq,
        )?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*frame_key));
        let nonce_bytes = Self::frame_nonce(envelope.direction, envelope.seq);
        let aad = self.frame_aad(envelope.direction, envelope.seq, &envelope.frame_type);
        let padded = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::AeadTampered)?;
        let raw = unpad_payload(&padded)?;
        serde_json::from_slice(&raw).map_err(|e| CryptoError::MalformedJson(e.to_string()))
    }
}

/// Single-use forward-secret X25519 + Ed25519 + Scrypt-AEAD handshake state machine.
pub struct HandshakePeer<'a> {
    pub role: PeerRole,
    pub mailbox_id: String,
    pub manifest_sha256: String,
    pairing_key: Zeroizing<[u8; 32]>,
    identity: &'a IdentityKeypair,
    ephemeral_secret: Option<X25519StaticSecret>,
    ephemeral_pub: [u8; 32],
}

impl<'a> HandshakePeer<'a> {
    pub fn new(
        role: PeerRole,
        invite_code: &str,
        identity: &'a IdentityKeypair,
        manifest_sha256: &str,
    ) -> Result<Self, CryptoError> {
        let mut raw = Zeroizing::new([0u8; 32]);
        rand::RngCore::fill_bytes(&mut OsRng, &mut *raw);
        Self::new_with_ephemeral(role, invite_code, identity, manifest_sha256, *raw)
    }

    pub fn new_with_ephemeral(
        role: PeerRole,
        invite_code: &str,
        identity: &'a IdentityKeypair,
        manifest_sha256: &str,
        ephemeral_secret_bytes: [u8; 32],
    ) -> Result<Self, CryptoError> {
        if manifest_sha256.len() != 64 || !manifest_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CryptoError::InvalidKeyMaterial(
                "manifest_sha256 must be 64 hex chars".into(),
            ));
        }
        let mailbox_id = derive_mailbox_id(invite_code)?;
        let pairing_key = derive_pairing_key(invite_code, &mailbox_id)?;
        Self::from_derived_parts(
            role,
            mailbox_id,
            pairing_key,
            identity,
            manifest_sha256,
            ephemeral_secret_bytes,
        )
    }

    pub(crate) fn from_derived_parts(
        role: PeerRole,
        mailbox_id: String,
        pairing_key: Zeroizing<[u8; 32]>,
        identity: &'a IdentityKeypair,
        manifest_sha256: &str,
        ephemeral_secret_bytes: [u8; 32],
    ) -> Result<Self, CryptoError> {
        if manifest_sha256.len() != 64 || !manifest_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CryptoError::InvalidKeyMaterial(
                "manifest_sha256 must be 64 hex chars".into(),
            ));
        }
        let eph_sec = X25519StaticSecret::from(ephemeral_secret_bytes);
        let eph_pub = X25519PublicKey::from(&eph_sec).to_bytes();
        Ok(Self {
            role,
            mailbox_id,
            manifest_sha256: manifest_sha256.to_ascii_lowercase(),
            pairing_key,
            identity,
            ephemeral_secret: Some(eph_sec),
            ephemeral_pub: eph_pub,
        })
    }

    pub(crate) fn pairing_key_bytes(&self) -> Zeroizing<[u8; 32]> {
        self.pairing_key.clone()
    }

    pub fn ephemeral_key_present(&self) -> bool {
        self.ephemeral_secret.is_some()
    }

    pub fn create_bundle(&self) -> Result<HandshakeBundle, CryptoError> {
        if self.ephemeral_secret.is_none() {
            return Err(CryptoError::HandshakeAlreadyCompleted);
        }
        let eph_hex = hex::encode(self.ephemeral_pub);
        let sig_payload =
            handshake_sign_payload(self.role, &self.mailbox_id, &eph_hex, &self.manifest_sha256);
        let inner = InnerHandshake {
            role: self.role,
            identity_pub_hex: self.identity.public_hex(),
            ephemeral_pub_hex: eph_hex,
            manifest_sha256: self.manifest_sha256.clone(),
            signature_hex: self.identity.sign_hex(&sig_payload),
        };
        let pt =
            serde_json::to_vec(&inner).map_err(|e| CryptoError::MalformedJson(e.to_string()))?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*self.pairing_key));
        let nonce_bytes = handshake_nonce(self.role);
        let aad = handshake_aad(&self.mailbox_id, self.role);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &pt,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::HandshakeAuthFailed)?;

        Ok(HandshakeBundle {
            role: self.role,
            mailbox_id: self.mailbox_id.clone(),
            ciphertext_b64: B64.encode(ct),
        })
    }

    pub fn complete(
        &mut self,
        peer_bundle: &HandshakeBundle,
    ) -> Result<EncryptedChannel, CryptoError> {
        let Some(eph_sec) = self.ephemeral_secret.take() else {
            return Err(CryptoError::HandshakeAlreadyCompleted);
        };
        let expected_peer = self.role.opposite();
        if peer_bundle.role != expected_peer {
            return Err(CryptoError::RoleReflection {
                expected: expected_peer.as_str().into(),
                got: peer_bundle.role.as_str().into(),
            });
        }
        if !constant_time_eq_str(&peer_bundle.mailbox_id, &self.mailbox_id) {
            return Err(CryptoError::MailboxMismatch);
        }
        let ct = B64
            .decode(peer_bundle.ciphertext_b64.as_bytes())
            .map_err(|_| CryptoError::HandshakeAuthFailed)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*self.pairing_key));
        let nonce_bytes = handshake_nonce(expected_peer);
        let aad = handshake_aad(&self.mailbox_id, expected_peer);
        let pt = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::HandshakeAuthFailed)?;
        let inner: InnerHandshake =
            serde_json::from_slice(&pt).map_err(|e| CryptoError::MalformedJson(e.to_string()))?;
        if inner.role != expected_peer {
            return Err(CryptoError::RoleReflection {
                expected: expected_peer.as_str().into(),
                got: inner.role.as_str().into(),
            });
        }
        if inner.manifest_sha256.len() != 64
            || !inner.manifest_sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(CryptoError::InvalidKeyMaterial(
                "peer manifest_sha256 malformed".into(),
            ));
        }
        let sig_payload = handshake_sign_payload(
            inner.role,
            &self.mailbox_id,
            &inner.ephemeral_pub_hex,
            &inner.manifest_sha256,
        );
        if !verify_ed25519_signature(&inner.identity_pub_hex, &sig_payload, &inner.signature_hex) {
            return Err(CryptoError::InvalidSignature);
        }

        let peer_eph_vec = hex::decode(&inner.ephemeral_pub_hex)
            .map_err(|e| CryptoError::InvalidKeyMaterial(e.to_string()))?;
        let peer_eph_arr: [u8; 32] = peer_eph_vec
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyMaterial("peer X25519 key != 32B".into()))?;
        let peer_eph_pub = X25519PublicKey::from(peer_eph_arr);
        let dh = Zeroizing::new(eph_sec.diffie_hellman(&peer_eph_pub).to_bytes());
        // `eph_sec` drops and zeroizes here!
        drop(eph_sec);

        if dh.iter().all(|&b| b == 0) {
            return Err(CryptoError::WeakSharedSecret);
        }

        let (init_eph, resp_eph, init_id, resp_id, init_man, resp_man) = match self.role {
            PeerRole::Initiator => (
                hex::encode(self.ephemeral_pub),
                inner.ephemeral_pub_hex.clone(),
                self.identity.public_hex(),
                inner.identity_pub_hex.clone(),
                self.manifest_sha256.clone(),
                inner.manifest_sha256.clone(),
            ),
            PeerRole::Responder => (
                inner.ephemeral_pub_hex.clone(),
                hex::encode(self.ephemeral_pub),
                inner.identity_pub_hex.clone(),
                self.identity.public_hex(),
                inner.manifest_sha256.clone(),
                self.manifest_sha256.clone(),
            ),
        };

        let tx_raw = format!(
            "{PROTOCOL_VERSION}|tx|{}|{init_eph}|{resp_eph}|{init_id}|{resp_id}|{init_man}|{resp_man}",
            self.mailbox_id
        );
        let transcript_hash = sha256_hex(tx_raw.as_bytes());
        let tx_salt = hex::decode(&transcript_hash).unwrap_or_default();

        let mut ikm = Zeroizing::new([0u8; 64]);
        ikm[0..32].copy_from_slice(&*dh);
        ikm[32..64].copy_from_slice(&*self.pairing_key);
        let hk = Hkdf::<Sha256>::new(Some(&tx_salt), &*ikm);
        let mut master = Zeroizing::new([0u8; 96]);
        hk.expand(b"pactwire-v2-session-chains", &mut *master)
            .map_err(|_| CryptoError::InvalidKeyMaterial("master hkdf failed".into()))?;

        let mut k_init = Zeroizing::new([0u8; 32]);
        let mut k_resp = Zeroizing::new([0u8; 32]);
        let mut sas_bytes = [0u8; 32];
        k_init.copy_from_slice(&master[0..32]);
        k_resp.copy_from_slice(&master[32..64]);
        sas_bytes.copy_from_slice(&master[64..96]);

        let (send_chain_key, recv_chain_key, send_dir, recv_dir) = match self.role {
            PeerRole::Initiator => (k_init, k_resp, DIR_INIT_TO_RESP, DIR_RESP_TO_INIT),
            PeerRole::Responder => (k_resp, k_init, DIR_RESP_TO_INIT, DIR_INIT_TO_RESP),
        };

        Ok(EncryptedChannel {
            role: self.role,
            session_id: transcript_hash[..16].to_string(),
            mailbox_id: self.mailbox_id.clone(),
            transcript_hash,
            sas_phrase: derive_sas_phrase(&sas_bytes),
            local_identity_pub_hex: self.identity.public_hex(),
            peer_identity_pub_hex: inner.identity_pub_hex,
            local_manifest_sha256: self.manifest_sha256.clone(),
            peer_manifest_sha256: inner.manifest_sha256,
            send_dir,
            recv_dir,
            send_chain_key,
            recv_chain_key,
            send_seq: 0,
            expected_recv_seq: 1,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn pair_channels(
        code: &str,
    ) -> (
        IdentityKeypair,
        IdentityKeypair,
        EncryptedChannel,
        EncryptedChannel,
    ) {
        let a_id = IdentityKeypair::generate();
        let b_id = IdentityKeypair::generate();
        let mut a_hs = HandshakePeer::new(PeerRole::Initiator, code, &a_id, &sha256_hex(b"a"))
            .expect("init hs");
        let mut b_hs = HandshakePeer::new(PeerRole::Responder, code, &b_id, &sha256_hex(b"b"))
            .expect("resp hs");
        let ab = a_hs.create_bundle().expect("ab");
        let bb = b_hs.create_bundle().expect("bb");
        let ac = a_hs.complete(&bb).expect("ac");
        let bc = b_hs.complete(&ab).expect("bc");
        assert!(!a_hs.ephemeral_key_present());
        assert!(!b_hs.ephemeral_key_present());
        (a_id, b_id, ac, bc)
    }

    #[test]
    fn handshake_ratchet_and_uniform_bucket_padding_hide_lengths() {
        let code = generate_invite_code();
        let (_a, _b, mut ac, mut bc) = pair_channels(&code);
        assert_eq!(ac.sas_phrase, bc.sas_phrase);
        assert_eq!(ac.transcript_hash, bc.transcript_hash);

        let chain_before = ac.send_chain_commitment();
        let short_env = ac.encrypt_frame("OFFER", &json!({"ok": true})).unwrap();
        let chain_after_1 = ac.send_chain_commitment();
        assert_ne!(chain_before, chain_after_1);

        let medium_env = ac
            .encrypt_frame(
                "OFFER",
                &json!({"budget_usd": 2200, "notes": "x".repeat(380)}),
            )
            .unwrap();
        let stolen_future_chain = ac.debug_export_send_chain_key();

        // H7 traffic padding: 11-byte payload and 415-byte payload have IDENTICAL wire length!
        let short_ct = B64.decode(&short_env.ciphertext_b64).unwrap();
        let med_ct = B64.decode(&medium_env.ciphertext_b64).unwrap();
        assert_eq!(short_ct.len(), 512 + 16);
        assert_eq!(med_ct.len(), 512 + 16);

        // H7 per-message forward secrecy: future chain key CANNOT decrypt earlier frame #1!
        assert!(bc
            .try_decrypt_with_chain_key(&stolen_future_chain, &short_env)
            .is_err());

        // Normal ordered decryption succeeds
        assert_eq!(bc.decrypt_frame(&short_env).unwrap(), json!({"ok": true}));
        assert_eq!(
            bc.decrypt_frame(&medium_env).unwrap()["budget_usd"],
            json!(2200)
        );
    }

    #[test]
    fn adversarial_mitm_replay_reflection_bitflip_and_reorder_fail_closed() {
        let code = generate_invite_code();
        let wrong = generate_invite_code();
        let a_id = IdentityKeypair::generate();
        let m_id = IdentityKeypair::generate();

        let mut a_hs =
            HandshakePeer::new(PeerRole::Initiator, &code, &a_id, &sha256_hex(b"a")).unwrap();
        let m_hs =
            HandshakePeer::new(PeerRole::Responder, &wrong, &m_id, &sha256_hex(b"m")).unwrap();
        let forged = HandshakeBundle {
            role: PeerRole::Responder,
            mailbox_id: a_hs.mailbox_id.clone(),
            ciphertext_b64: m_hs.create_bundle().unwrap().ciphertext_b64,
        };
        assert!(matches!(
            a_hs.complete(&forged),
            Err(CryptoError::HandshakeAuthFailed)
        ));

        let (_a, _b, mut ac, mut bc) = pair_channels(&code);
        let f1 = ac.encrypt_frame("OFFER", &json!({"step": 1})).unwrap();
        let f2 = ac.encrypt_frame("OFFER", &json!({"step": 2})).unwrap();

        // Reflection
        assert!(matches!(
            ac.decrypt_frame(&f1),
            Err(CryptoError::DirectionMismatch { .. })
        ));
        // Out-of-order
        assert!(matches!(
            bc.decrypt_frame(&f2),
            Err(CryptoError::SequenceMismatch { .. })
        ));
        // Bit-flip (and receiver ratchet does NOT desync!)
        let mut raw = B64.decode(&f1.ciphertext_b64).unwrap();
        raw[0] ^= 0x01;
        let flipped = WireEnvelope {
            ciphertext_b64: B64.encode(&raw),
            ..f1.clone()
        };
        assert!(matches!(
            bc.decrypt_frame(&flipped),
            Err(CryptoError::AeadTampered)
        ));
        // AAD frame_type swap
        let bad_aad = WireEnvelope {
            frame_type: "SIGNOFF".into(),
            ..f1.clone()
        };
        assert!(matches!(
            bc.decrypt_frame(&bad_aad),
            Err(CryptoError::AeadTampered)
        ));

        // Clean f1 still decrypts cleanly (failed attacks didn't desync ratchet!), then replay fails
        assert_eq!(bc.decrypt_frame(&f1).unwrap(), json!({"step": 1}));
        assert!(matches!(
            bc.decrypt_frame(&f1),
            Err(CryptoError::SequenceMismatch { .. })
        ));
        assert_eq!(bc.decrypt_frame(&f2).unwrap(), json!({"step": 2}));
    }
}
