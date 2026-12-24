//! Bilateral human-signed Ed25519 pact receipts and SQLite WAL out-of-band SignoffQueue.
//!
//! Security properties:
//! - Agent processes NEVER load or touch `operator.key`.
//! - Proposals are written to `<state_dir>/signoff_queue.sqlite3` by the agent; human operators
//!   sign out-of-band via `pactwire sign --state-dir <dir> --pact-id <id> --operator-key <path>`.
//! - 4-way key separation enforced cryptographically during signing, sealing, and offline
//!   `verify_receipt()`:
//!     1. `initiator_operator_pub != responder_operator_pub`
//!     2. `initiator_operator_pub != initiator_node_pub` and `!= responder_node_pub`
//!     3. `responder_operator_pub != responder_node_pub` and `!= initiator_node_pub`
//!     4. Both Ed25519 signatures bind `pact_id`, `session_id`, `transcript_hash`, and `terms_sha256`.

use crate::crypto::{
    canonical_json_bytes, constant_time_eq_str, sha256_hex, verify_ed25519_signature,
    IdentityKeypair, PeerRole, PROTOCOL_VERSION,
};
use crate::hardware::{
    p256_public_fingerprint, verify_webauthn_p256_assertion, WebAuthnAssertion, ALGO_ED25519,
    ALGO_WEBAUTHN_ES256,
};
use chrono::Utc;
use rand::rngs::OsRng;
use rand::RngCore;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PactError {
    #[error(
        "operator key cannot match agent node transport key (separation of privilege violation)"
    )]
    OperatorMatchesNodeKey,
    #[error("signoff verification failed: {0}")]
    InvalidSignoff(String),
    #[error("receipt verification failed: {0}")]
    InvalidReceipt(String),
    #[error("proposal '{0}' not found in out-of-band signoff queue")]
    ProposalNotFound(String),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PactProposal {
    pub protocol: String,
    pub pact_id: String,
    pub session_id: String,
    pub transcript_hash: String,
    pub initiator_node_pub_hex: String,
    pub responder_node_pub_hex: String,
    pub initiator_manifest_sha256: String,
    pub responder_manifest_sha256: String,
    pub terms: Value,
    pub terms_sha256: String,
    pub pact_sha256: String,
    pub created_at_utc: String,
}

impl PactProposal {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        session_id: &str,
        transcript_hash: &str,
        initiator_node_pub_hex: &str,
        responder_node_pub_hex: &str,
        initiator_manifest_sha256: &str,
        responder_manifest_sha256: &str,
        terms: Value,
    ) -> Self {
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let pact_id = format!("pact-{}", hex::encode(rnd));
        let terms_sha256 = sha256_hex(&canonical_json_bytes(&terms));
        let pact_sha256 = compute_pact_sha256(&pact_id, session_id, transcript_hash, &terms_sha256);
        Self {
            protocol: PROTOCOL_VERSION.to_string(),
            pact_id,
            session_id: session_id.to_string(),
            transcript_hash: transcript_hash.to_string(),
            initiator_node_pub_hex: initiator_node_pub_hex.to_string(),
            responder_node_pub_hex: responder_node_pub_hex.to_string(),
            initiator_manifest_sha256: initiator_manifest_sha256.to_string(),
            responder_manifest_sha256: responder_manifest_sha256.to_string(),
            terms,
            terms_sha256,
            pact_sha256,
            created_at_utc: Utc::now().to_rfc3339(),
        }
    }
}

pub fn compute_pact_sha256(
    pact_id: &str,
    session_id: &str,
    transcript_hash: &str,
    terms_sha256: &str,
) -> String {
    let material =
        format!("{PROTOCOL_VERSION}|pact|{pact_id}|{session_id}|{transcript_hash}|{terms_sha256}");
    sha256_hex(material.as_bytes())
}

pub fn signoff_signing_payload(pact_sha256: &str, signer_role: PeerRole) -> Vec<u8> {
    format!(
        "{PROTOCOL_VERSION}|signoff|{pact_sha256}|{}",
        signer_role.as_str()
    )
    .into_bytes()
}

fn default_ed25519() -> String {
    ALGO_ED25519.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HumanSignoff {
    pub pact_id: String,
    pub pact_sha256: String,
    pub signer_role: PeerRole,
    #[serde(default = "default_ed25519")]
    pub algorithm: String,
    pub operator_pub_hex: String,
    pub operator_fingerprint: String,
    pub signature_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webauthn: Option<WebAuthnAssertion>,
    pub signed_at_utc: String,
}

impl HumanSignoff {
    fn validate_proposal_hashes(proposal: &PactProposal) -> Result<(), PactError> {
        let recomputed_terms = sha256_hex(&canonical_json_bytes(&proposal.terms));
        if !constant_time_eq_str(&recomputed_terms, &proposal.terms_sha256) {
            return Err(PactError::InvalidSignoff(
                "proposal terms_sha256 mismatch".into(),
            ));
        }
        let recomputed_pact = compute_pact_sha256(
            &proposal.pact_id,
            &proposal.session_id,
            &proposal.transcript_hash,
            &recomputed_terms,
        );
        if !constant_time_eq_str(&recomputed_pact, &proposal.pact_sha256) {
            return Err(PactError::InvalidSignoff(
                "proposal pact_sha256 mismatch".into(),
            ));
        }
        Ok(())
    }

    /// Sign a `PactProposal` out-of-band using an operator `Ed25519` key distinct from node transport keys.
    pub fn sign_proposal(
        proposal: &PactProposal,
        signer_role: PeerRole,
        operator_key: &IdentityKeypair,
    ) -> Result<Self, PactError> {
        let op_pub = operator_key.public_hex();
        if constant_time_eq_str(&op_pub, &proposal.initiator_node_pub_hex)
            || constant_time_eq_str(&op_pub, &proposal.responder_node_pub_hex)
        {
            return Err(PactError::OperatorMatchesNodeKey);
        }
        Self::validate_proposal_hashes(proposal)?;

        let msg = signoff_signing_payload(&proposal.pact_sha256, signer_role);
        let signature_hex = operator_key.sign_hex(&msg);
        Ok(Self {
            pact_id: proposal.pact_id.clone(),
            pact_sha256: proposal.pact_sha256.clone(),
            signer_role,
            algorithm: ALGO_ED25519.to_string(),
            operator_pub_hex: op_pub,
            operator_fingerprint: operator_key.fingerprint(),
            signature_hex,
            webauthn: None,
            signed_at_utc: Utc::now().to_rfc3339(),
        })
    }

    /// Wrap and verify a hardware W3C WebAuthn / FIDO2 / Passkey / YubiKey P-256 (`ES256`) assertion.
    pub fn from_webauthn_assertion(
        proposal: &PactProposal,
        signer_role: PeerRole,
        pub_sec1_hex: String,
        signature_hex: String,
        assertion: WebAuthnAssertion,
    ) -> Result<Self, PactError> {
        if constant_time_eq_str(&pub_sec1_hex, &proposal.initiator_node_pub_hex)
            || constant_time_eq_str(&pub_sec1_hex, &proposal.responder_node_pub_hex)
        {
            return Err(PactError::OperatorMatchesNodeKey);
        }
        Self::validate_proposal_hashes(proposal)?;
        let msg = signoff_signing_payload(&proposal.pact_sha256, signer_role);
        verify_webauthn_p256_assertion(&pub_sec1_hex, &msg, &signature_hex, &assertion)
            .map_err(|e| PactError::InvalidSignoff(e.to_string()))?;

        let fp = p256_public_fingerprint(&pub_sec1_hex);
        Ok(Self {
            pact_id: proposal.pact_id.clone(),
            pact_sha256: proposal.pact_sha256.clone(),
            signer_role,
            algorithm: ALGO_WEBAUTHN_ES256.to_string(),
            operator_pub_hex: pub_sec1_hex,
            operator_fingerprint: fp,
            signature_hex,
            webauthn: Some(assertion),
            signed_at_utc: Utc::now().to_rfc3339(),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BilateralReceipt {
    pub protocol: String,
    pub proposal: PactProposal,
    pub initiator_signoff: HumanSignoff,
    pub responder_signoff: HumanSignoff,
    pub sealed_at_utc: String,
    pub receipt_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptVerification {
    pub valid: bool,
    pub pact_id: String,
    pub pact_sha256: String,
    pub initiator_operator_fp: String,
    pub responder_operator_fp: String,
    pub errors: Vec<String>,
}

fn compute_receipt_sha256(
    proposal: &PactProposal,
    init_sig: &HumanSignoff,
    resp_sig: &HumanSignoff,
) -> String {
    let body = json!({
        "protocol": PROTOCOL_VERSION,
        "pact_sha256": proposal.pact_sha256,
        "initiator_algorithm": init_sig.algorithm,
        "initiator_operator_pub_hex": init_sig.operator_pub_hex,
        "initiator_signature_hex": init_sig.signature_hex,
        "initiator_webauthn": init_sig.webauthn,
        "responder_algorithm": resp_sig.algorithm,
        "responder_operator_pub_hex": resp_sig.operator_pub_hex,
        "responder_signature_hex": resp_sig.signature_hex,
        "responder_webauthn": resp_sig.webauthn,
    });
    sha256_hex(&canonical_json_bytes(&body))
}

pub fn verify_single_signoff(
    proposal: &PactProposal,
    signoff: &HumanSignoff,
    expected_role: PeerRole,
) -> Result<(), PactError> {
    if signoff.signer_role != expected_role {
        return Err(PactError::InvalidSignoff(format!(
            "role mismatch: expected {}, got {}",
            expected_role.as_str(),
            signoff.signer_role.as_str()
        )));
    }
    if signoff.pact_id != proposal.pact_id {
        return Err(PactError::InvalidSignoff("signoff pact_id mismatch".into()));
    }
    if !constant_time_eq_str(&signoff.pact_sha256, &proposal.pact_sha256) {
        return Err(PactError::InvalidSignoff(
            "signoff pact_sha256 mismatch".into(),
        ));
    }
    if constant_time_eq_str(&signoff.operator_pub_hex, &proposal.initiator_node_pub_hex)
        || constant_time_eq_str(&signoff.operator_pub_hex, &proposal.responder_node_pub_hex)
    {
        return Err(PactError::OperatorMatchesNodeKey);
    }
    let msg = signoff_signing_payload(&proposal.pact_sha256, expected_role);
    match signoff.algorithm.as_str() {
        ALGO_ED25519 => {
            if !verify_ed25519_signature(&signoff.operator_pub_hex, &msg, &signoff.signature_hex) {
                return Err(PactError::InvalidSignoff(
                    "Ed25519 signature verification failed".into(),
                ));
            }
        }
        ALGO_WEBAUTHN_ES256 => {
            let Some(assertion) = signoff.webauthn.as_ref() else {
                return Err(PactError::InvalidSignoff(
                    "missing webauthn assertion metadata for webauthn-es256 signoff".into(),
                ));
            };
            verify_webauthn_p256_assertion(
                &signoff.operator_pub_hex,
                &msg,
                &signoff.signature_hex,
                assertion,
            )
            .map_err(|e| PactError::InvalidSignoff(e.to_string()))?;
        }
        other => {
            return Err(PactError::InvalidSignoff(format!(
                "unsupported signoff algorithm '{other}'"
            )));
        }
    }
    Ok(())
}

/// Seal a verified bilateral human-signed receipt (refuses to seal if any cryptographic check fails).
pub fn seal_bilateral_receipt(
    proposal: PactProposal,
    initiator_signoff: HumanSignoff,
    responder_signoff: HumanSignoff,
) -> Result<BilateralReceipt, PactError> {
    let receipt_sha256 = compute_receipt_sha256(&proposal, &initiator_signoff, &responder_signoff);
    let receipt = BilateralReceipt {
        protocol: PROTOCOL_VERSION.to_string(),
        proposal,
        initiator_signoff,
        responder_signoff,
        sealed_at_utc: Utc::now().to_rfc3339(),
        receipt_sha256,
    };
    let check = verify_receipt(&receipt);
    if !check.valid {
        return Err(PactError::InvalidReceipt(check.errors.join("; ")));
    }
    Ok(receipt)
}

/// 100% offline cryptographic verification of a `BilateralReceipt`.
pub fn verify_receipt(receipt: &BilateralReceipt) -> ReceiptVerification {
    let mut errors = Vec::new();
    let p = &receipt.proposal;

    if receipt.protocol != PROTOCOL_VERSION || p.protocol != PROTOCOL_VERSION {
        errors.push(format!(
            "unsupported protocol version (expected {PROTOCOL_VERSION})"
        ));
    }

    let recomputed_terms = sha256_hex(&canonical_json_bytes(&p.terms));
    if !constant_time_eq_str(&recomputed_terms, &p.terms_sha256) {
        errors.push("terms_sha256 does not match canonical proposal.terms".to_string());
    }

    let recomputed_pact = compute_pact_sha256(
        &p.pact_id,
        &p.session_id,
        &p.transcript_hash,
        &recomputed_terms,
    );
    if !constant_time_eq_str(&recomputed_pact, &p.pact_sha256) {
        errors.push("pact_sha256 does not match header + terms hash".to_string());
    }

    // Distinct operator keys required for bilateral approval
    if constant_time_eq_str(
        &receipt.initiator_signoff.operator_pub_hex,
        &receipt.responder_signoff.operator_pub_hex,
    ) {
        errors.push(
            "initiator and responder operator keys must be distinct (self-bilateral forgery rejected)"
                .to_string(),
        );
    }

    if let Err(e) = verify_single_signoff(p, &receipt.initiator_signoff, PeerRole::Initiator) {
        errors.push(format!("initiator signoff invalid: {e}"));
    }
    if let Err(e) = verify_single_signoff(p, &receipt.responder_signoff, PeerRole::Responder) {
        errors.push(format!("responder signoff invalid: {e}"));
    }

    let expected_receipt_hash =
        compute_receipt_sha256(p, &receipt.initiator_signoff, &receipt.responder_signoff);
    if !constant_time_eq_str(&expected_receipt_hash, &receipt.receipt_sha256) {
        errors.push("receipt_sha256 mismatch".to_string());
    }

    ReceiptVerification {
        valid: errors.is_empty(),
        pact_id: p.pact_id.clone(),
        pact_sha256: p.pact_sha256.clone(),
        initiator_operator_fp: receipt.initiator_signoff.operator_fingerprint.clone(),
        responder_operator_fp: receipt.responder_signoff.operator_fingerprint.clone(),
        errors,
    }
}

/// Out-of-band SQLite WAL queue bridging an agent process (`pactwire mcp`/`invite`/`join`)
/// and a separate human signing process (`pactwire sign`) without exposing `operator.key`.
pub struct SignoffQueue {
    conn: Connection,
}

impl SignoffQueue {
    pub fn open(path: &Path) -> Result<Self, PactError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        Self::init_conn(conn)
    }

    pub fn in_memory() -> Result<Self, PactError> {
        let conn = Connection::open_in_memory()?;
        Self::init_conn(conn)
    }

    fn init_conn(conn: Connection) -> Result<Self, PactError> {
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA busy_timeout = 5000;
            CREATE TABLE IF NOT EXISTS proposals (
                pact_id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                local_role TEXT NOT NULL,
                proposal_json TEXT NOT NULL,
                created_at_utc TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS signoffs (
                pact_id TEXT NOT NULL,
                signer_role TEXT NOT NULL,
                signoff_json TEXT NOT NULL,
                submitted_at_utc TEXT NOT NULL,
                PRIMARY KEY (pact_id, signer_role)
            );
            ",
        )?;
        Ok(Self { conn })
    }

    pub fn put_proposal(
        &self,
        local_role: PeerRole,
        proposal: &PactProposal,
    ) -> Result<(), PactError> {
        let json_str = serde_json::to_string(proposal)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO proposals (pact_id, session_id, local_role, proposal_json, created_at_utc)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                proposal.pact_id,
                proposal.session_id,
                local_role.as_str(),
                json_str,
                proposal.created_at_utc
            ],
        )?;
        Ok(())
    }

    pub fn get_proposal(
        &self,
        pact_id: &str,
    ) -> Result<Option<(PeerRole, PactProposal)>, PactError> {
        let mut stmt = self
            .conn
            .prepare("SELECT local_role, proposal_json FROM proposals WHERE pact_id = ?1")?;
        let mut rows = stmt.query(params![pact_id])?;
        if let Some(row) = rows.next()? {
            let role_str: String = row.get(0)?;
            let json_str: String = row.get(1)?;
            let role =
                PeerRole::parse(&role_str).map_err(|e| PactError::InvalidSignoff(e.to_string()))?;
            let prop: PactProposal = serde_json::from_str(&json_str)?;
            return Ok(Some((role, prop)));
        }
        Ok(None)
    }

    pub fn list_proposals(&self) -> Result<Vec<(PeerRole, PactProposal)>, PactError> {
        let mut stmt = self.conn.prepare(
            "SELECT local_role, proposal_json FROM proposals ORDER BY created_at_utc DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            let role_str: String = r.get(0)?;
            let json_str: String = r.get(1)?;
            Ok((role_str, json_str))
        })?;
        let mut out = Vec::new();
        for item in rows {
            let (role_str, json_str) = item?;
            if let (Ok(role), Ok(prop)) = (
                PeerRole::parse(&role_str),
                serde_json::from_str::<PactProposal>(&json_str),
            ) {
                out.push((role, prop));
            }
        }
        Ok(out)
    }

    pub fn put_signoff(&self, signoff: &HumanSignoff) -> Result<(), PactError> {
        let json_str = serde_json::to_string(signoff)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO signoffs (pact_id, signer_role, signoff_json, submitted_at_utc)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                signoff.pact_id,
                signoff.signer_role.as_str(),
                json_str,
                signoff.signed_at_utc
            ],
        )?;
        Ok(())
    }

    pub fn get_signoff(
        &self,
        pact_id: &str,
        signer_role: PeerRole,
    ) -> Result<Option<HumanSignoff>, PactError> {
        let mut stmt = self
            .conn
            .prepare("SELECT signoff_json FROM signoffs WHERE pact_id = ?1 AND signer_role = ?2")?;
        let mut rows = stmt.query(params![pact_id, signer_role.as_str()])?;
        if let Some(row) = rows.next()? {
            let json_str: String = row.get(0)?;
            let sig: HumanSignoff = serde_json::from_str(&json_str)?;
            return Ok(Some(sig));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bilateral_receipt_verifies_offline_and_rejects_forgeries_and_tamper() {
        let node_a = IdentityKeypair::generate();
        let node_b = IdentityKeypair::generate();
        let op_a = IdentityKeypair::generate();
        let op_b = IdentityKeypair::generate();

        let prop = PactProposal::new(
            "sess-01",
            &sha256_hex(b"transcript"),
            &node_a.public_hex(),
            &node_b.public_hex(),
            &sha256_hex(b"m-a"),
            &sha256_hex(b"m-b"),
            json!({"scope": "API gateway", "proposed_rate_usd": 6500}),
        );

        // Agent self-sign with node.key MUST fail!
        assert!(matches!(
            HumanSignoff::sign_proposal(&prop, PeerRole::Initiator, &node_a),
            Err(PactError::OperatorMatchesNodeKey)
        ));

        let sig_a = HumanSignoff::sign_proposal(&prop, PeerRole::Initiator, &op_a).expect("sig a");
        let sig_b = HumanSignoff::sign_proposal(&prop, PeerRole::Responder, &op_b).expect("sig b");

        // Same operator signing both roles MUST fail!
        let fake_b_same_op =
            HumanSignoff::sign_proposal(&prop, PeerRole::Responder, &op_a).expect("raw sign");
        assert!(seal_bilateral_receipt(prop.clone(), sig_a.clone(), fake_b_same_op).is_err());

        // Valid bilateral receipt seals & verifies offline!
        let receipt = seal_bilateral_receipt(prop, sig_a, sig_b).expect("seal");
        assert!(verify_receipt(&receipt).valid);

        // 1-bit tamper on terms MUST fail offline verification!
        let mut tampered = receipt.clone();
        tampered.proposal.terms = json!({"scope": "API gateway", "proposed_rate_usd": 6501});
        let v = verify_receipt(&tampered);
        assert!(!v.valid);
        assert!(!v.errors.is_empty());
    }

    #[test]
    fn hybrid_webauthn_p256_hardware_and_ed25519_receipt_verifies_offline() {
        use crate::hardware::{
            WebAuthnSoftwareAuthenticator, FLAG_USER_PRESENT, FLAG_USER_VERIFIED,
        };

        let node_a = IdentityKeypair::generate();
        let node_b = IdentityKeypair::generate();
        let op_b = IdentityKeypair::generate();
        let prop = PactProposal::new(
            "sess-hw",
            &sha256_hex(b"hw-tx"),
            &node_a.public_hex(),
            &node_b.public_hex(),
            &sha256_hex(b"m-a"),
            &sha256_hex(b"m-b"),
            json!({"scope": "Hardware-signed SOW", "proposed_rate_usd": 8000}),
        );

        let mut passkey_a =
            WebAuthnSoftwareAuthenticator::generate("localhost", "http://localhost:8790");
        let msg_a = signoff_signing_payload(&prop.pact_sha256, PeerRole::Initiator);
        let (sig_hex, assertion) =
            passkey_a.sign_assertion(&msg_a, FLAG_USER_PRESENT | FLAG_USER_VERIFIED, true);
        let sig_a = HumanSignoff::from_webauthn_assertion(
            &prop,
            PeerRole::Initiator,
            passkey_a.public_sec1_hex(),
            sig_hex,
            assertion,
        )
        .expect("webauthn signoff");
        let sig_b =
            HumanSignoff::sign_proposal(&prop, PeerRole::Responder, &op_b).expect("ed25519");

        let receipt = seal_bilateral_receipt(prop, sig_a, sig_b).expect("seal hybrid");
        assert!(verify_receipt(&receipt).valid);

        // Tampering with rp_id inside WebAuthn assertion fails offline verification!
        let mut bad = receipt.clone();
        bad.initiator_signoff.webauthn.as_mut().unwrap().rp_id = "phishing.example".into();
        assert!(!verify_receipt(&bad).valid);
    }
}
