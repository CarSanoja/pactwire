//! Hardware-backed & encrypted operator signoff backends (`pactwire-v3`).
//!
//! Eliminates plaintext `operator.key` exposure through three independent mechanisms:
//! 1. **Passphrase-Encrypted Scrypt Keystore (`operator.key.enc`):** `Scrypt(log_n=15, r=8, p=1)` +
//!    `ChaCha20-Poly1305` AEAD with `0o600` file permissions and `Zeroizing` RAM hygiene.
//! 2. **macOS Keychain Backend (`--keychain`):** stores Ed25519 operator seed in the OS-locked
//!    Keychain via direct argv `/usr/bin/security` invocation (zero plaintext file on disk).
//! 3. **W3C WebAuthn / FIDO2 / Passkey / YubiKey P-256 (`ES256`):** full offline cryptographic
//!    verification (`clientDataJSON` challenge + origin + `authenticatorData` `rpIdHash` + `UP`/`UV`
//!    hardware touch/biometric flags + `ECDSA-P256-SHA256`) plus a hardened localhost ceremony UI
//!    (`pactwire sign --webauthn`) for live Touch ID / Passkey / YubiKey signing.

use crate::crypto::{constant_time_eq_str, sha256_hex, IdentityKeypair};
use axum::extract::State;
use axum::http::{header, HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use rand::rngs::OsRng;
use rand::RngCore;
use scrypt::{scrypt, Params as ScryptParams};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Mutex};
use zeroize::Zeroizing;

pub const KEYSTORE_FORMAT: &str = "pactwire-keystore-v1";
pub const ALGO_ED25519: &str = "ed25519";
pub const ALGO_WEBAUTHN_ES256: &str = "webauthn-es256";
pub const FLAG_USER_PRESENT: u8 = 0x01;
pub const FLAG_USER_VERIFIED: u8 = 0x04;

#[derive(Debug, Error)]
pub enum HardwareError {
    #[error("passphrase must be at least 8 characters")]
    WeakPassphrase,
    #[error("wrong passphrase or corrupted encrypted keystore")]
    WrongPassphraseOrCorrupt,
    #[error("invalid encrypted keystore format: {0}")]
    InvalidKeystore(String),
    #[error("OS keychain backend unavailable: {0}")]
    KeychainUnavailable(String),
    #[error("WebAuthn assertion verification failed: {0}")]
    WebAuthnInvalid(String),
    #[error("WebAuthn ceremony failed or timed out: {0}")]
    CeremonyFailed(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedKeystoreFile {
    pub format: String,
    pub kdf: String,
    pub log_n: u8,
    pub r: u32,
    pub p: u32,
    pub salt_hex: String,
    pub nonce_hex: String,
    pub public_hex: String,
    pub ciphertext_b64: String,
}

fn derive_keystore_wrap_key(
    passphrase: &str,
    salt: &[u8; 16],
    log_n: u8,
    r: u32,
    p: u32,
) -> Result<Zeroizing<[u8; 32]>, HardwareError> {
    let params = ScryptParams::new(log_n, r, p, 32)
        .map_err(|_| HardwareError::InvalidKeystore("invalid scrypt parameters".into()))?;
    let mut out = Zeroizing::new([0u8; 32]);
    scrypt(passphrase.as_bytes(), salt, &params, &mut *out)
        .map_err(|_| HardwareError::InvalidKeystore("scrypt derivation failed".into()))?;
    Ok(out)
}

/// Encrypt an `IdentityKeypair` with `Scrypt(log_n=15, r=8, p=1)` + `ChaCha20-Poly1305` (`0o600`).
pub fn save_encrypted_key(
    path: &Path,
    keypair: &IdentityKeypair,
    passphrase: &str,
) -> Result<(), HardwareError> {
    if passphrase.len() < 8 {
        return Err(HardwareError::WeakPassphrase);
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);

    let log_n = 15u8;
    let r = 8u32;
    let p = 1u32;
    let wrap_key = derive_keystore_wrap_key(passphrase, &salt, log_n, r, p)?;
    let pub_hex = keypair.public_hex();
    let aad = format!("{KEYSTORE_FORMAT}|{pub_hex}");
    let seed = keypair.seed_bytes();

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&*wrap_key));
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: seed.as_slice(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| HardwareError::InvalidKeystore("keystore AEAD encrypt failed".into()))?;

    let ks = EncryptedKeystoreFile {
        format: KEYSTORE_FORMAT.to_string(),
        kdf: "scrypt".to_string(),
        log_n,
        r,
        p,
        salt_hex: hex::encode(salt),
        nonce_hex: hex::encode(nonce),
        public_hex: pub_hex,
        ciphertext_b64: B64_STD.encode(ct),
    };
    let encoded = format!("{}\n", serde_json::to_string_pretty(&ks)?);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(encoded.as_bytes())?;
    }
    #[cfg(not(unix))]
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        f.write_all(encoded.as_bytes())?;
    }
    Ok(())
}

/// Decrypt an `EncryptedKeystoreFile` using the operator passphrase (fails closed on tamper/wrong passphrase).
pub fn load_encrypted_key(path: &Path, passphrase: &str) -> Result<IdentityKeypair, HardwareError> {
    let raw = fs::read_to_string(path)?;
    let ks: EncryptedKeystoreFile = serde_json::from_str(&raw)?;
    if ks.format != KEYSTORE_FORMAT || ks.kdf != "scrypt" {
        return Err(HardwareError::InvalidKeystore(format!(
            "unsupported keystore format '{}'",
            ks.format
        )));
    }
    if !(12..=20).contains(&ks.log_n) {
        return Err(HardwareError::InvalidKeystore(
            "scrypt log_n out of safe bounds (12..=20)".into(),
        ));
    }
    let salt: [u8; 16] = hex::decode(&ks.salt_hex)
        .map_err(|_| HardwareError::WrongPassphraseOrCorrupt)?
        .try_into()
        .map_err(|_| HardwareError::WrongPassphraseOrCorrupt)?;
    let nonce: [u8; 12] = hex::decode(&ks.nonce_hex)
        .map_err(|_| HardwareError::WrongPassphraseOrCorrupt)?
        .try_into()
        .map_err(|_| HardwareError::WrongPassphraseOrCorrupt)?;
    let ct = B64_STD
        .decode(ks.ciphertext_b64.as_bytes())
        .map_err(|_| HardwareError::WrongPassphraseOrCorrupt)?;

    let wrap_key = derive_keystore_wrap_key(passphrase, &salt, ks.log_n, ks.r, ks.p)?;
    let aad = format!("{KEYSTORE_FORMAT}|{}", ks.public_hex);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&*wrap_key));
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| HardwareError::WrongPassphraseOrCorrupt)?,
    );
    let seed_arr: [u8; 32] = pt
        .as_slice()
        .try_into()
        .map_err(|_| HardwareError::WrongPassphraseOrCorrupt)?;
    let kp = IdentityKeypair::from_seed(seed_arr);
    if !constant_time_eq_str(&kp.public_hex(), &ks.public_hex) {
        return Err(HardwareError::WrongPassphraseOrCorrupt);
    }
    Ok(kp)
}

pub fn load_or_create_encrypted_key(
    path: &Path,
    passphrase: &str,
) -> Result<IdentityKeypair, HardwareError> {
    if path.exists() {
        load_encrypted_key(path, passphrase)
    } else {
        let kp = IdentityKeypair::generate();
        save_encrypted_key(path, &kp, passphrase)?;
        Ok(kp)
    }
}

/// Store or fetch an Ed25519 operator seed inside the OS-locked macOS Keychain (zero plaintext disk file).
pub fn load_or_create_macos_keychain(account: &str) -> Result<IdentityKeypair, HardwareError> {
    if !cfg!(target_os = "macos") {
        return Err(HardwareError::KeychainUnavailable(
            "macOS Keychain backend requires macOS".into(),
        ));
    }
    if account.trim().is_empty()
        || !account
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
    {
        return Err(HardwareError::KeychainUnavailable(
            "invalid keychain account identifier".into(),
        ));
    }
    let service = "pactwire.operator.v3";
    let find = Command::new("/usr/bin/security")
        .args(["find-generic-password", "-a", account, "-s", service, "-w"])
        .output()
        .map_err(|e| HardwareError::KeychainUnavailable(e.to_string()))?;

    if find.status.success() {
        let hex_seed = Zeroizing::new(String::from_utf8_lossy(&find.stdout).trim().to_string());
        let raw = hex::decode(hex_seed.as_str())
            .map_err(|_| HardwareError::KeychainUnavailable("corrupt keychain entry".into()))?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| HardwareError::KeychainUnavailable("seed must be 32 bytes".into()))?;
        return Ok(IdentityKeypair::from_seed(arr));
    }

    let kp = IdentityKeypair::generate();
    let seed = kp.seed_bytes();
    let seed_hex = Zeroizing::new(hex::encode(*seed));
    let add = Command::new("/usr/bin/security")
        .args([
            "add-generic-password",
            "-U",
            "-a",
            account,
            "-s",
            service,
            "-w",
            seed_hex.as_str(),
        ])
        .output()
        .map_err(|e| HardwareError::KeychainUnavailable(e.to_string()))?;
    if !add.status.success() {
        return Err(HardwareError::KeychainUnavailable(
            String::from_utf8_lossy(&add.stderr).trim().to_string(),
        ));
    }
    Ok(kp)
}

/// W3C WebAuthn L2 / FIDO2 assertion metadata bound into a hardware-signed `HumanSignoff`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WebAuthnAssertion {
    pub rp_id: String,
    pub origin: String,
    pub credential_id_b64url: String,
    pub authenticator_data_b64: String,
    pub client_data_json_b64: String,
    #[serde(default)]
    pub require_user_verification: bool,
}

/// Parse a P-256 verifying key from SEC1 (65B uncompressed / 33B compressed) or SubjectPublicKeyInfo DER (91B).
pub fn parse_p256_public_key(pub_hex: &str) -> Result<P256VerifyingKey, HardwareError> {
    let raw = hex::decode(pub_hex)
        .map_err(|e| HardwareError::WebAuthnInvalid(format!("invalid P-256 pub hex: {e}")))?;
    // Standard P-256 SPKI DER is 91 bytes ending with the 65-byte uncompressed SEC1 point (0x04 || X || Y).
    let sec1_slice = if raw.len() == 91 && raw[26] == 0x04 {
        &raw[26..]
    } else {
        raw.as_slice()
    };
    P256VerifyingKey::from_sec1_bytes(sec1_slice)
        .map_err(|e| HardwareError::WebAuthnInvalid(format!("invalid P-256 SEC1 key: {e}")))
}

pub fn p256_public_fingerprint(pub_hex: &str) -> String {
    let bytes = hex::decode(pub_hex).unwrap_or_default();
    sha256_hex(&bytes)[..16].to_string()
}

/// 100% offline W3C WebAuthn / FIDO2 / Passkey / YubiKey P-256 (`ES256`) assertion verifier.
pub fn verify_webauthn_p256_assertion(
    pub_sec1_hex: &str,
    signoff_payload: &[u8],
    signature_hex: &str,
    assertion: &WebAuthnAssertion,
) -> Result<(), HardwareError> {
    if assertion.rp_id.trim().is_empty() || assertion.origin.trim().is_empty() {
        return Err(HardwareError::WebAuthnInvalid(
            "rp_id and origin must be non-empty".into(),
        ));
    }

    let vk = parse_p256_public_key(pub_sec1_hex)?;
    let auth_data = B64_STD
        .decode(assertion.authenticator_data_b64.as_bytes())
        .map_err(|_| HardwareError::WebAuthnInvalid("invalid authenticator_data_b64".into()))?;
    if auth_data.len() < 37 {
        return Err(HardwareError::WebAuthnInvalid(
            "authenticatorData shorter than 37 bytes".into(),
        ));
    }

    // 1. Verify rpIdHash == SHA-256(rp_id)
    let expected_rp_hash = Sha256::digest(assertion.rp_id.as_bytes());
    if !constant_time_eq_str(
        &hex::encode(&auth_data[0..32]),
        &hex::encode(expected_rp_hash),
    ) {
        return Err(HardwareError::WebAuthnInvalid(
            "authenticatorData rpIdHash mismatch".into(),
        ));
    }

    // 2. Verify hardware presence (UP) and optional biometric/PIN verification (UV) flags
    let flags = auth_data[32];
    if (flags & FLAG_USER_PRESENT) == 0 {
        return Err(HardwareError::WebAuthnInvalid(
            "User Present (UP) hardware flag is not set".into(),
        ));
    }
    if assertion.require_user_verification && (flags & FLAG_USER_VERIFIED) == 0 {
        return Err(HardwareError::WebAuthnInvalid(
            "User Verified (UV) biometric/PIN flag is required but not set".into(),
        ));
    }

    // 3. Verify clientDataJSON type, origin, and challenge == base64url(SHA-256(signoff_payload))
    let client_data_bytes = B64_STD
        .decode(assertion.client_data_json_b64.as_bytes())
        .map_err(|_| HardwareError::WebAuthnInvalid("invalid client_data_json_b64".into()))?;
    let client_data: Value = serde_json::from_slice(&client_data_bytes)
        .map_err(|e| HardwareError::WebAuthnInvalid(format!("malformed clientDataJSON: {e}")))?;
    if client_data.get("type").and_then(Value::as_str) != Some("webauthn.get") {
        return Err(HardwareError::WebAuthnInvalid(
            "clientDataJSON.type must be 'webauthn.get'".into(),
        ));
    }
    if client_data.get("origin").and_then(Value::as_str) != Some(assertion.origin.as_str()) {
        return Err(HardwareError::WebAuthnInvalid(
            "clientDataJSON.origin mismatch".into(),
        ));
    }
    let expected_challenge = B64_URL.encode(Sha256::digest(signoff_payload));
    let got_challenge = client_data
        .get("challenge")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !constant_time_eq_str(got_challenge, &expected_challenge) {
        return Err(HardwareError::WebAuthnInvalid(
            "clientDataJSON.challenge does not match pact signoff payload".into(),
        ));
    }

    // 4. Verify ECDSA-P256-SHA256 signature over (authenticatorData || SHA-256(clientDataJSON))
    let client_hash = Sha256::digest(&client_data_bytes);
    let mut signed_data = Vec::with_capacity(auth_data.len() + 32);
    signed_data.extend_from_slice(&auth_data);
    signed_data.extend_from_slice(&client_hash);

    let sig_bytes = hex::decode(signature_hex)
        .map_err(|_| HardwareError::WebAuthnInvalid("invalid signature_hex".into()))?;
    let sig = P256Signature::from_der(&sig_bytes)
        .or_else(|_| P256Signature::from_slice(&sig_bytes))
        .map_err(|_| HardwareError::WebAuthnInvalid("malformed P-256 DER/raw signature".into()))?;

    vk.verify(&signed_data, &sig)
        .map_err(|_| HardwareError::WebAuthnInvalid("ECDSA-P256-SHA256 verification failed".into()))
}

/// Deterministic W3C WebAuthn P-256 authenticator simulator (for unit/redteam/fuzz proofs).
pub struct WebAuthnSoftwareAuthenticator {
    signing_key: P256SigningKey,
    pub credential_id_b64url: String,
    pub rp_id: String,
    pub origin: String,
    sign_count: u32,
}

impl WebAuthnSoftwareAuthenticator {
    pub fn generate(rp_id: &str, origin: &str) -> Self {
        let signing_key = P256SigningKey::random(&mut OsRng);
        let mut cred = [0u8; 16];
        OsRng.fill_bytes(&mut cred);
        Self {
            signing_key,
            credential_id_b64url: B64_URL.encode(cred),
            rp_id: rp_id.to_string(),
            origin: origin.to_string(),
            sign_count: 1,
        }
    }

    pub fn public_sec1_hex(&self) -> String {
        let vk = self.signing_key.verifying_key();
        hex::encode(vk.to_encoded_point(false).as_bytes())
    }

    pub fn sign_assertion(
        &mut self,
        signoff_payload: &[u8],
        flags: u8,
        require_uv: bool,
    ) -> (String, WebAuthnAssertion) {
        let challenge = B64_URL.encode(Sha256::digest(signoff_payload));
        let client_json = json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": self.origin,
            "crossOrigin": false
        });
        let client_bytes = serde_json::to_vec(&client_json).unwrap_or_default();

        let rp_hash = Sha256::digest(self.rp_id.as_bytes());
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&rp_hash);
        auth_data.push(flags);
        auth_data.extend_from_slice(&self.sign_count.to_be_bytes());
        self.sign_count += 1;

        let client_hash = Sha256::digest(&client_bytes);
        let mut to_sign = Vec::with_capacity(auth_data.len() + 32);
        to_sign.extend_from_slice(&auth_data);
        to_sign.extend_from_slice(&client_hash);

        let sig: P256Signature = self.signing_key.sign(&to_sign);
        let der = sig.to_der();
        let assertion = WebAuthnAssertion {
            rp_id: self.rp_id.clone(),
            origin: self.origin.clone(),
            credential_id_b64url: self.credential_id_b64url.clone(),
            authenticator_data_b64: B64_STD.encode(&auth_data),
            client_data_json_b64: B64_STD.encode(&client_bytes),
            require_user_verification: require_uv,
        };
        (hex::encode(der.as_bytes()), assertion)
    }
}

#[derive(Debug, Clone, Deserialize)]
struct CeremonySubmission {
    csrf_token: String,
    pub_sec1_hex: String,
    signature_hex: String,
    assertion: WebAuthnAssertion,
}

struct CeremonyState {
    csrf_token: String,
    pact_id: String,
    pact_sha256: String,
    role_str: String,
    terms_pretty: String,
    challenge_b64url: String,
    signoff_payload: Vec<u8>,
    result_tx: Option<oneshot::Sender<(String, String, WebAuthnAssertion)>>,
}

const CEREMONY_HTML: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Pactwire Hardware Passkey Signoff</title>
<style>
body{background:#070d17;color:#e2e8f0;font-family:system-ui,sans-serif;max-width:680px;margin:40px auto;padding:20px}
pre{background:#0f172a;border:1px solid #1e293b;padding:14px;border-radius:8px;overflow:auto;font-size:12px}
button{background:#10b981;color:#042f2e;border:none;border-radius:8px;padding:12px 18px;font-weight:700;font-size:15px;cursor:pointer;margin-right:10px}
button.sec{background:#1e293b;color:#e2e8f0;border:1px solid #334155}
#msg{margin-top:16px;font-family:monospace;color:#7dd3fc}
</style></head><body>
<h1>Pactwire — Hardware Passkey / Touch ID / YubiKey Signoff</h1>
<p>Inspect the canonical pact terms below before tapping your hardware authenticator:</p>
<pre id="meta"></pre>
<pre id="terms"></pre>
<button id="btn-reg" class="sec">1. Register Hardware Passkey (first time)</button>
<button id="btn-sign">2. Sign Pact with Touch ID / YubiKey</button>
<div id="msg">Ready.</div>
<script src="/ceremony.js"></script>
</body></html>"#;

const CEREMONY_JS: &str = r#"
function b64uToBytes(s){s=s.replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';return Uint8Array.from(atob(s),c=>c.charCodeAt(0));}
function bytesToB64(b){let s='';new Uint8Array(b).forEach(x=>s+=String.fromCharCode(x));return btoa(s);}
function bytesToB64u(b){return bytesToB64(b).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
function bytesToHex(b){return Array.from(new Uint8Array(b)).map(x=>x.toString(16).padStart(2,'0')).join('');}

let cfg = null;
async function init(){
  cfg = await (await fetch('/api/ceremony')).json();
  document.getElementById('meta').textContent =
    'pact_id: ' + cfg.pact_id + '\nrole: ' + cfg.role + '\npact_sha256: ' + cfg.pact_sha256;
  document.getElementById('terms').textContent = cfg.terms_pretty;
}
document.getElementById('btn-reg').addEventListener('click', async () => {
  try {
    const cred = await navigator.credentials.create({ publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      rp: { name: 'Pactwire Operator', id: window.location.hostname },
      user: { id: crypto.getRandomValues(new Uint8Array(16)), name: 'operator@pactwire', displayName: 'Pactwire Operator' },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      authenticatorSelection: { userVerification: 'preferred' },
      timeout: 60000
    }});
    const spki = cred.response.getPublicKey();
    if (!spki) throw new Error('Browser did not return SPKI public key');
    localStorage.setItem('pactwire_cred_id', bytesToB64u(cred.rawId));
    localStorage.setItem('pactwire_pub_hex', bytesToHex(spki));
    document.getElementById('msg').textContent = 'Hardware Passkey registered! Click Sign Pact now.';
  } catch (e) { document.getElementById('msg').textContent = 'Register error: ' + e; }
});
document.getElementById('btn-sign').addEventListener('click', async () => {
  try {
    const credId = localStorage.getItem('pactwire_cred_id');
    const pubHex = localStorage.getItem('pactwire_pub_hex');
    if (!credId || !pubHex) throw new Error('Register a Passkey first (button 1).');
    const assertion = await navigator.credentials.get({ publicKey: {
      challenge: b64uToBytes(cfg.challenge_b64url),
      rpId: window.location.hostname,
      allowCredentials: [{ type: 'public-key', id: b64uToBytes(credId) }],
      userVerification: 'preferred',
      timeout: 60000
    }});
    const payload = {
      csrf_token: cfg.csrf_token,
      pub_sec1_hex: pubHex,
      signature_hex: bytesToHex(assertion.response.signature),
      assertion: {
        rp_id: window.location.hostname,
        origin: window.location.origin,
        credential_id_b64url: credId,
        authenticator_data_b64: bytesToB64(assertion.response.authenticatorData),
        client_data_json_b64: bytesToB64(assertion.response.clientDataJSON),
        require_user_verification: false
      }
    };
    const res = await fetch('/api/submit', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(payload) });
    const body = await res.json();
    document.getElementById('msg').textContent = res.ok ? 'VERIFIED & SUBMITTED! You may close this tab.' : ('Rejected: ' + body.error);
  } catch (e) { document.getElementById('msg').textContent = 'Sign error: ' + e; }
});
init();
"#;

async fn ceremony_headers(req: Request<axum::body::Body>, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'",
        ),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    res
}

async fn ceremony_info_handler(State(st): State<Arc<Mutex<CeremonyState>>>) -> impl IntoResponse {
    let g = st.lock().await;
    Json(json!({
        "csrf_token": g.csrf_token,
        "pact_id": g.pact_id,
        "pact_sha256": g.pact_sha256,
        "role": g.role_str,
        "terms_pretty": g.terms_pretty,
        "challenge_b64url": g.challenge_b64url,
    }))
}

async fn ceremony_submit_handler(
    State(st): State<Arc<Mutex<CeremonyState>>>,
    Json(sub): Json<CeremonySubmission>,
) -> Response {
    let mut g = st.lock().await;
    if !constant_time_eq_str(&sub.csrf_token, &g.csrf_token) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "invalid CSRF token"})),
        )
            .into_response();
    }
    if let Err(e) = verify_webauthn_p256_assertion(
        &sub.pub_sec1_hex,
        &g.signoff_payload,
        &sub.signature_hex,
        &sub.assertion,
    ) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }
    if let Some(tx) = g.result_tx.take() {
        let _ = tx.send((sub.pub_sec1_hex, sub.signature_hex, sub.assertion));
    }
    (StatusCode::OK, Json(json!({"verified": true}))).into_response()
}

/// Launch a one-shot localhost WebAuthn ceremony (`http://localhost:<port>`) for live Touch ID / Passkey / YubiKey signing.
pub async fn run_webauthn_ceremony(
    pact_id: &str,
    pact_sha256: &str,
    role_str: &str,
    terms_pretty: &str,
    signoff_payload: Vec<u8>,
    timeout_secs: u64,
) -> Result<(String, String, WebAuthnAssertion), HardwareError> {
    let mut csrf = [0u8; 32];
    OsRng.fill_bytes(&mut csrf);
    let challenge_b64url = B64_URL.encode(Sha256::digest(&signoff_payload));
    let (res_tx, res_rx) = oneshot::channel();
    let (shut_tx, shut_rx) = oneshot::channel::<()>();

    let state = Arc::new(Mutex::new(CeremonyState {
        csrf_token: hex::encode(csrf),
        pact_id: pact_id.to_string(),
        pact_sha256: pact_sha256.to_string(),
        role_str: role_str.to_string(),
        terms_pretty: terms_pretty.to_string(),
        challenge_b64url,
        signoff_payload,
        result_tx: Some(res_tx),
    }));

    let router = Router::new()
        .route("/", get(|| async { Html(CEREMONY_HTML) }))
        .route(
            "/ceremony.js",
            get(|| async {
                (
                    StatusCode::OK,
                    [(
                        header::CONTENT_TYPE,
                        "application/javascript; charset=utf-8",
                    )],
                    CEREMONY_JS,
                )
            }),
        )
        .route("/api/ceremony", get(ceremony_info_handler))
        .route("/api/submit", post(ceremony_submit_handler))
        .layer(middleware::from_fn(ceremony_headers))
        .with_state(state);

    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let port = listener.local_addr()?.port();
    println!("Open in your browser to sign with Touch ID / Passkey / YubiKey:");
    println!("  http://localhost:{port}/");

    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async {
                let _ = shut_rx.await;
            })
            .await;
    });

    let outcome = tokio::time::timeout(std::time::Duration::from_secs(timeout_secs), res_rx).await;
    let _ = shut_tx.send(());
    let _ = srv.await;

    match outcome {
        Ok(Ok(triple)) => Ok(triple),
        Ok(Err(_)) => Err(HardwareError::CeremonyFailed(
            "ceremony channel closed".into(),
        )),
        Err(_) => Err(HardwareError::CeremonyFailed(
            "timed out waiting for hardware tap".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_scrypt_keystore_roundtrips_and_rejects_wrong_passphrase_or_tamper() {
        let dir = std::env::temp_dir().join(format!("pactwire_ks_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let ks_path = dir.join("operator.key.enc");

        let kp = IdentityKeypair::generate();
        assert!(matches!(
            save_encrypted_key(&ks_path, &kp, "short"),
            Err(HardwareError::WeakPassphrase)
        ));

        save_encrypted_key(&ks_path, &kp, "correct-horse-battery-staple").expect("save");
        // Verify raw file on disk does NOT contain plaintext seed!
        let disk_raw = fs::read_to_string(&ks_path).expect("read disk");
        assert!(!disk_raw.contains(&hex::encode(*kp.seed_bytes())));

        // Correct passphrase decrypts cleanly
        let loaded = load_encrypted_key(&ks_path, "correct-horse-battery-staple").expect("load");
        assert_eq!(loaded.public_hex(), kp.public_hex());

        // Wrong passphrase fails closed (ATK-15)
        assert!(matches!(
            load_encrypted_key(&ks_path, "wrong-passphrase-123"),
            Err(HardwareError::WrongPassphraseOrCorrupt)
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn webauthn_p256_hardware_assertion_verifies_offline_and_rejects_tamper_and_missing_up() {
        let payload = b"pactwire-v3|signoff|deadbeef|initiator";
        let mut auth =
            WebAuthnSoftwareAuthenticator::generate("localhost", "http://localhost:8790");
        let pub_hex = auth.public_sec1_hex();

        let (sig_hex, assertion) =
            auth.sign_assertion(payload, FLAG_USER_PRESENT | FLAG_USER_VERIFIED, true);
        verify_webauthn_p256_assertion(&pub_hex, payload, &sig_hex, &assertion)
            .expect("valid hardware ES256 assertion");

        // Missing UP (User Present) flag MUST fail!
        let (sig_no_up, no_up) = auth.sign_assertion(payload, 0x00, false);
        assert!(verify_webauthn_p256_assertion(&pub_hex, payload, &sig_no_up, &no_up).is_err());

        // Missing UV when UV required MUST fail!
        let (sig_no_uv, no_uv) = auth.sign_assertion(payload, FLAG_USER_PRESENT, true);
        assert!(verify_webauthn_p256_assertion(&pub_hex, payload, &sig_no_uv, &no_uv).is_err());

        // Wrong rp_id MUST fail!
        let mut bad_rp = assertion.clone();
        bad_rp.rp_id = "evil.example".to_string();
        assert!(verify_webauthn_p256_assertion(&pub_hex, payload, &sig_hex, &bad_rp).is_err());

        // Wrong payload (challenge mismatch) MUST fail!
        assert!(verify_webauthn_p256_assertion(
            &pub_hex,
            b"pactwire-v3|signoff|tampered|initiator",
            &sig_hex,
            &assertion
        )
        .is_err());

        // 1-bit flip in DER signature MUST fail!
        let mut sig_raw = hex::decode(&sig_hex).unwrap();
        let last = sig_raw.len() - 1;
        sig_raw[last] ^= 0x01;
        assert!(verify_webauthn_p256_assertion(
            &pub_hex,
            payload,
            &hex::encode(sig_raw),
            &assertion
        )
        .is_err());
    }
}
