//! Async `PactSession` coordinating E2E ratcheted transport, multi-turn DLP firewall,
//! SQLite audit ledger, and out-of-band bilateral human signoff over the blind relay.

use crate::crypto::{
    generate_invite_code, sha256_hex, CryptoError, EncryptedChannel, HandshakePeer,
    IdentityKeypair, PeerRole,
};
use crate::firewall::{
    wrap_inbound_peer_message, DisclosureContract, DisclosureFirewall, FirewallError, FirewallStats,
};
use crate::ledger::{AuditLedger, LedgerError};
use crate::pact::{
    seal_bilateral_receipt, verify_single_signoff, BilateralReceipt, HumanSignoff, PactError,
    PactProposal, SignoffQueue,
};
use crate::relay::{RelayClient, RelayError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use thiserror::Error;

pub const FRAME_MSG: &str = "MSG";
pub const FRAME_OFFER: &str = "OFFER";
pub const FRAME_COUNTER: &str = "COUNTER";
pub const FRAME_ACCEPT: &str = "ACCEPT";
pub const FRAME_REJECT: &str = "REJECT";
pub const FRAME_PROPOSAL: &str = "PROPOSAL";
pub const FRAME_SIGNOFF: &str = "SIGNOFF";

#[derive(Debug, Error)]
pub enum SessionError {
    #[error("session not yet paired with peer")]
    NotPaired,
    #[error("session already paired or handshake already started")]
    AlreadyStarted,
    #[error("peer handshake did not arrive before timeout")]
    HandshakeTimeout,
    #[error("frame_type 'SIGNOFF' is reserved for verified out-of-band human signoffs")]
    SignoffFrameReserved,
    #[error("proposal '{0}' not found in session")]
    UnknownProposal(String),
    #[error("timeout waiting for bilateral human signoff on '{0}'")]
    SignoffTimeout(String),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("relay error: {0}")]
    Relay(#[from] RelayError),
    #[error("firewall blocked outbound payload: {0}")]
    Firewall(#[from] FirewallError),
    #[error("ledger error: {0}")]
    Ledger(#[from] LedgerError),
    #[error("pact error: {0}")]
    Pact(#[from] PactError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboundEvent {
    pub relay_frame_id: u64,
    pub seq: u64,
    pub frame_type: String,
    pub wrapped_payload: Value,
    pub pact_id: Option<String>,
    pub receipt_sealed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionStatus {
    pub state_dir: String,
    pub role: Option<PeerRole>,
    pub paired: bool,
    pub mailbox_id: Option<String>,
    pub session_id: Option<String>,
    pub sas_phrase: Option<String>,
    pub local_node_fingerprint: String,
    pub peer_node_fingerprint: Option<String>,
    pub contract_name: String,
    pub contract_manifest_sha256: String,
    pub firewall: FirewallStats,
    pub pending_proposals: Vec<String>,
    pub sealed_receipts: Vec<String>,
}

pub struct PactSession {
    state_dir: PathBuf,
    node_key: IdentityKeypair,
    relay: RelayClient,
    firewall: DisclosureFirewall,
    ledger: AuditLedger,
    signoff_queue: SignoffQueue,
    role: Option<PeerRole>,
    pending_invite: Option<String>,
    pending_mailbox: Option<String>,
    pending_handshake: Option<PendingHandshakeState>,
    channel: Option<EncryptedChannel>,
    last_relay_frame_id: u64,
    proposals: HashMap<String, PactProposal>,
    signoffs: HashMap<(String, PeerRole), HumanSignoff>,
    sent_local_signoffs: HashMap<String, bool>,
    receipts: HashMap<String, BilateralReceipt>,
}

struct PendingHandshakeState {
    manifest_sha256: String,
    pairing_key: zeroize::Zeroizing<[u8; 32]>,
    eph_secret_bytes: zeroize::Zeroizing<[u8; 32]>,
    ratchet_secret_bytes: zeroize::Zeroizing<[u8; 32]>,
    role: PeerRole,
    mailbox_id: String,
}

impl PactSession {
    pub fn open(
        state_dir: &Path,
        relay_url: &str,
        contract: DisclosureContract,
    ) -> Result<Self, SessionError> {
        let relay = RelayClient::new(relay_url)?;
        Self::open_with_client(state_dir, relay, contract)
    }

    pub fn open_with_client(
        state_dir: &Path,
        relay: RelayClient,
        contract: DisclosureContract,
    ) -> Result<Self, SessionError> {
        fs::create_dir_all(state_dir)?;
        let node_key = IdentityKeypair::load_or_create(&state_dir.join("node.key"))?;
        let ledger = AuditLedger::open(&state_dir.join("audit.sqlite3"))?;
        let signoff_queue = SignoffQueue::open(&state_dir.join("signoff_queue.sqlite3"))?;
        let firewall = DisclosureFirewall::new(contract);

        Ok(Self {
            state_dir: state_dir.to_path_buf(),
            node_key,
            relay,
            firewall,
            ledger,
            signoff_queue,
            role: None,
            pending_invite: None,
            pending_mailbox: None,
            pending_handshake: None,
            channel: None,
            last_relay_frame_id: 0,
            proposals: HashMap::new(),
            signoffs: HashMap::new(),
            sent_local_signoffs: HashMap::new(),
            receipts: HashMap::new(),
        })
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn node_public_hex(&self) -> String {
        self.node_key.public_hex()
    }

    pub fn node_fingerprint(&self) -> String {
        self.node_key.fingerprint()
    }

    pub fn channel(&self) -> Option<&EncryptedChannel> {
        self.channel.as_ref()
    }

    pub fn ledger(&self) -> &AuditLedger {
        &self.ledger
    }

    pub fn firewall(&self) -> &DisclosureFirewall {
        &self.firewall
    }

    pub fn get_proposal(&self, pact_id: &str) -> Option<&PactProposal> {
        self.proposals.get(pact_id)
    }

    pub fn get_receipt(&self, pact_id: &str) -> Option<&BilateralReceipt> {
        self.receipts.get(pact_id)
    }

    pub fn status(&self) -> SessionStatus {
        let ch = self.channel.as_ref();
        SessionStatus {
            state_dir: self.state_dir.to_string_lossy().to_string(),
            role: self.role,
            paired: ch.is_some(),
            mailbox_id: ch
                .map(|c| c.mailbox_id.clone())
                .or_else(|| self.pending_mailbox.clone()),
            session_id: ch.map(|c| c.session_id.clone()),
            sas_phrase: ch.map(|c| c.sas_phrase.clone()),
            local_node_fingerprint: self.node_key.fingerprint(),
            peer_node_fingerprint: ch.map(|c| c.peer_identity_pub_hex[..16].to_string()),
            contract_name: self.firewall.contract().name.clone(),
            contract_manifest_sha256: self.firewall.contract().manifest_sha256(),
            firewall: self.firewall.stats(),
            pending_proposals: self.proposals.keys().cloned().collect(),
            sealed_receipts: self.receipts.keys().cloned().collect(),
        }
    }

    /// Initiator step 1: generate high-entropy invite code and post encrypted handshake bundle.
    pub async fn create_invite(&mut self) -> Result<(String, String), SessionError> {
        if self.channel.is_some() || self.pending_handshake.is_some() {
            return Err(SessionError::AlreadyStarted);
        }
        let invite_code = generate_invite_code();
        let manifest_sha256 = self.firewall.contract().manifest_sha256();
        let mut eph_bytes = zeroize::Zeroizing::new([0u8; 32]);
        let mut ratchet_bytes = zeroize::Zeroizing::new([0u8; 32]);
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut *eph_bytes);
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut *ratchet_bytes);

        let hs = HandshakePeer::new_with_ephemeral(
            PeerRole::Initiator,
            &invite_code,
            &self.node_key,
            &manifest_sha256,
            *eph_bytes,
            *ratchet_bytes,
        )?;
        let mailbox_id = hs.mailbox_id.clone();
        let pairing_key = hs.pairing_key_bytes();
        let bundle = hs.create_bundle()?;
        self.relay.post_handshake(&mailbox_id, &bundle).await?;

        self.role = Some(PeerRole::Initiator);
        self.pending_invite = Some(invite_code.clone());
        self.pending_mailbox = Some(mailbox_id.clone());
        self.pending_handshake = Some(PendingHandshakeState {
            manifest_sha256,
            pairing_key,
            eph_secret_bytes: eph_bytes,
            ratchet_secret_bytes: ratchet_bytes,
            role: PeerRole::Initiator,
            mailbox_id: mailbox_id.clone(),
        });

        self.ledger.append(
            &mailbox_id,
            "INVITE_CREATED",
            &json!({
                "role": "initiator",
                "mailbox_id": mailbox_id,
                "node_fingerprint": self.node_key.fingerprint(),
            }),
        )?;

        Ok((invite_code, mailbox_id))
    }

    /// Initiator step 2: wait for responder handshake on the blind relay and complete E2E pairing.
    pub async fn await_peer(&mut self, wait_secs: f64) -> Result<SessionStatus, SessionError> {
        if self.channel.is_some() {
            return Ok(self.status());
        }
        let Some(pending) = self.pending_handshake.as_ref() else {
            return Err(SessionError::NotPaired);
        };
        let peer_role = pending.role.opposite();
        let Some(peer_bundle) = self
            .relay
            .get_handshake(&pending.mailbox_id, peer_role, wait_secs)
            .await?
        else {
            return Err(SessionError::HandshakeTimeout);
        };
        let pending = self
            .pending_handshake
            .take()
            .ok_or(SessionError::NotPaired)?;
        let mut hs = HandshakePeer::from_derived_parts(
            pending.role,
            pending.mailbox_id,
            pending.pairing_key,
            &self.node_key,
            &pending.manifest_sha256,
            *pending.eph_secret_bytes,
            *pending.ratchet_secret_bytes,
        )?;
        let ch = hs.complete(&peer_bundle)?;
        let sid = ch.session_id.clone();
        let sas = ch.sas_phrase.clone();
        let peer_fp = ch.peer_identity_pub_hex[..16].to_string();
        self.channel = Some(ch);
        self.pending_invite = None;

        self.ledger.append(
            &sid,
            "HANDSHAKE_COMPLETE",
            &json!({
                "role": "initiator",
                "sas_phrase": sas,
                "peer_fingerprint": peer_fp,
            }),
        )?;

        Ok(self.status())
    }

    /// Responder: join an invite code, post responder bundle, fetch initiator bundle, and pair E2E.
    pub async fn join_invite(
        &mut self,
        invite_code: &str,
        wait_secs: f64,
    ) -> Result<SessionStatus, SessionError> {
        if self.channel.is_some() || self.pending_handshake.is_some() {
            return Err(SessionError::AlreadyStarted);
        }
        let manifest_sha256 = self.firewall.contract().manifest_sha256();
        let mut hs = HandshakePeer::new(
            PeerRole::Responder,
            invite_code,
            &self.node_key,
            &manifest_sha256,
        )?;
        let mailbox_id = hs.mailbox_id.clone();
        let bundle = hs.create_bundle()?;
        self.relay.post_handshake(&mailbox_id, &bundle).await?;

        let Some(peer_bundle) = self
            .relay
            .get_handshake(&mailbox_id, PeerRole::Initiator, wait_secs)
            .await?
        else {
            return Err(SessionError::HandshakeTimeout);
        };
        let ch = hs.complete(&peer_bundle)?;
        let sid = ch.session_id.clone();
        let sas = ch.sas_phrase.clone();
        let peer_fp = ch.peer_identity_pub_hex[..16].to_string();
        self.role = Some(PeerRole::Responder);
        self.pending_mailbox = Some(mailbox_id);
        self.channel = Some(ch);

        self.ledger.append(
            &sid,
            "HANDSHAKE_COMPLETE",
            &json!({
                "role": "responder",
                "sas_phrase": sas,
                "peer_fingerprint": peer_fp,
            }),
        )?;

        Ok(self.status())
    }

    /// Inspect outbound JSON via stateful DisclosureFirewall, encrypt with HKDF ratchet + bucket padding, and send.
    pub async fn send_message(
        &mut self,
        frame_type: &str,
        payload: &Value,
    ) -> Result<(u64, u64), SessionError> {
        if frame_type.eq_ignore_ascii_case(FRAME_SIGNOFF) {
            return Err(SessionError::SignoffFrameReserved);
        }
        let sid = self
            .channel
            .as_ref()
            .ok_or(SessionError::NotPaired)?
            .session_id
            .clone();

        if let Err(fw_err) = self.firewall.inspect_outbound(payload) {
            self.ledger.append(
                &sid,
                "FIREWALL_BLOCKED",
                &json!({
                    "frame_type": frame_type,
                    "reason": fw_err.to_string(),
                }),
            )?;
            return Err(SessionError::Firewall(fw_err));
        }

        let ch = self.channel.as_mut().ok_or(SessionError::NotPaired)?;
        let env = ch.encrypt_frame(frame_type, payload)?;
        let seq = env.seq;
        let mb = ch.mailbox_id.clone();
        let frame_id = self.relay.post_frame(&mb, &env).await?;

        self.ledger.append(
            &sid,
            "FRAME_SENT",
            &json!({
                "relay_frame_id": frame_id,
                "seq": seq,
                "frame_type": frame_type,
                "payload_sha256": sha256_hex(payload.to_string().as_bytes()),
            }),
        )?;
        Ok((frame_id, seq))
    }

    /// Propose a binding agreement: runs terms through DisclosureFirewall, writes to OOB SignoffQueue, and sends E2E.
    pub async fn propose_pact(&mut self, terms: Value) -> Result<PactProposal, SessionError> {
        let role = self.role.ok_or(SessionError::NotPaired)?;
        let sid = self
            .channel
            .as_ref()
            .ok_or(SessionError::NotPaired)?
            .session_id
            .clone();

        if let Err(fw_err) = self.firewall.inspect_outbound(&terms) {
            self.ledger.append(
                &sid,
                "FIREWALL_BLOCKED",
                &json!({
                    "frame_type": FRAME_PROPOSAL,
                    "reason": fw_err.to_string(),
                }),
            )?;
            return Err(SessionError::Firewall(fw_err));
        }

        let ch = self.channel.as_mut().ok_or(SessionError::NotPaired)?;
        let (init_pub, resp_pub, init_m, resp_m) = match role {
            PeerRole::Initiator => (
                ch.local_identity_pub_hex.clone(),
                ch.peer_identity_pub_hex.clone(),
                ch.local_manifest_sha256.clone(),
                ch.peer_manifest_sha256.clone(),
            ),
            PeerRole::Responder => (
                ch.peer_identity_pub_hex.clone(),
                ch.local_identity_pub_hex.clone(),
                ch.peer_manifest_sha256.clone(),
                ch.local_manifest_sha256.clone(),
            ),
        };
        let proposal = PactProposal::new(
            &ch.session_id,
            &ch.transcript_hash,
            &init_pub,
            &resp_pub,
            &init_m,
            &resp_m,
            terms,
        );
        let prop_val = serde_json::to_value(&proposal)?;
        let env = ch.encrypt_frame(FRAME_PROPOSAL, &prop_val)?;
        let mb = ch.mailbox_id.clone();
        self.relay.post_frame(&mb, &env).await?;

        self.signoff_queue.put_proposal(role, &proposal)?;
        self.proposals
            .insert(proposal.pact_id.clone(), proposal.clone());
        self.ledger.append(
            &sid,
            "PACT_PROPOSED",
            &json!({
                "pact_id": proposal.pact_id,
                "pact_sha256": proposal.pact_sha256,
            }),
        )?;
        Ok(proposal)
    }

    /// Verify and transmit a local human operator's Ed25519 signoff over the E2E channel.
    pub async fn submit_local_signoff(
        &mut self,
        signoff: HumanSignoff,
    ) -> Result<Option<BilateralReceipt>, SessionError> {
        let role = self.role.ok_or(SessionError::NotPaired)?;
        let proposal = self
            .proposals
            .get(&signoff.pact_id)
            .ok_or_else(|| SessionError::UnknownProposal(signoff.pact_id.clone()))?
            .clone();
        verify_single_signoff(&proposal, &signoff, role)?;

        self.signoff_queue.put_signoff(&signoff)?;
        self.signoffs
            .insert((signoff.pact_id.clone(), role), signoff.clone());

        if !self
            .sent_local_signoffs
            .get(&signoff.pact_id)
            .copied()
            .unwrap_or(false)
        {
            let ch = self.channel.as_mut().ok_or(SessionError::NotPaired)?;
            let val = serde_json::to_value(&signoff)?;
            let env = ch.encrypt_frame(FRAME_SIGNOFF, &val)?;
            let mb = ch.mailbox_id.clone();
            let sid = ch.session_id.clone();
            self.relay.post_frame(&mb, &env).await?;
            self.sent_local_signoffs
                .insert(signoff.pact_id.clone(), true);
            self.ledger.append(
                &sid,
                "HUMAN_SIGNOFF_SENT",
                &json!({
                    "pact_id": signoff.pact_id,
                    "role": role.as_str(),
                    "operator_fp": signoff.operator_fingerprint,
                }),
            )?;
        }

        self.try_seal_receipt(&signoff.pact_id)
    }

    /// Direct human signing helper (used by CLI demos/tests with an explicitly supplied `operator.key`).
    pub async fn human_sign_pact(
        &mut self,
        pact_id: &str,
        operator_key: &IdentityKeypair,
    ) -> Result<(HumanSignoff, Option<BilateralReceipt>), SessionError> {
        let role = self.role.ok_or(SessionError::NotPaired)?;
        let proposal = self
            .proposals
            .get(pact_id)
            .ok_or_else(|| SessionError::UnknownProposal(pact_id.to_string()))?
            .clone();
        let signoff = HumanSignoff::sign_proposal(&proposal, role, operator_key)?;
        let receipt = self.submit_local_signoff(signoff.clone()).await?;
        Ok((signoff, receipt))
    }

    /// Poll blind relay for inbound frames, decrypt + verify ratchet/MAC, update peer-taint guard,
    /// record proposals into the OOB `SignoffQueue`, and auto-seal receipts when both signoffs arrive.
    pub async fn poll_messages(
        &mut self,
        wait_secs: f64,
    ) -> Result<Vec<InboundEvent>, SessionError> {
        let role = self.role.ok_or(SessionError::NotPaired)?;
        let (mb, recv_dir, sid, peer_fp) = {
            let ch = self.channel.as_ref().ok_or(SessionError::NotPaired)?;
            (
                ch.mailbox_id.clone(),
                ch.recv_direction(),
                ch.session_id.clone(),
                ch.peer_identity_pub_hex[..16].to_string(),
            )
        };

        let frames = self
            .relay
            .get_frames(&mb, self.last_relay_frame_id, Some(recv_dir), wait_secs)
            .await?;

        let mut events = Vec::with_capacity(frames.len());
        for sf in frames {
            let payload = {
                let ch = self.channel.as_mut().ok_or(SessionError::NotPaired)?;
                ch.decrypt_frame(&sf.envelope)?
            };
            self.last_relay_frame_id = self.last_relay_frame_id.max(sf.id);

            let mut pact_id_out: Option<String> = None;
            let mut sealed = false;

            if sf.envelope.frame_type == FRAME_PROPOSAL {
                let prop: PactProposal = serde_json::from_value(payload.clone())?;
                // Verify proposal binds THIS exact session_id and transcript_hash!
                let ch = self.channel.as_ref().ok_or(SessionError::NotPaired)?;
                if prop.session_id != ch.session_id || prop.transcript_hash != ch.transcript_hash {
                    return Err(SessionError::Pact(PactError::InvalidReceipt(
                        "peer proposal session_id or transcript_hash mismatch".into(),
                    )));
                }
                self.firewall.record_inbound_peer_payload(&prop.terms);
                self.signoff_queue.put_proposal(role, &prop)?;
                pact_id_out = Some(prop.pact_id.clone());
                self.proposals.insert(prop.pact_id.clone(), prop.clone());
                self.ledger.append(
                    &sid,
                    "PACT_PROPOSAL_RECEIVED",
                    &json!({
                        "pact_id": prop.pact_id,
                        "pact_sha256": prop.pact_sha256,
                    }),
                )?;
            } else if sf.envelope.frame_type == FRAME_SIGNOFF {
                let sig: HumanSignoff = serde_json::from_value(payload.clone())?;
                let peer_role = role.opposite();
                let proposal = self
                    .proposals
                    .get(&sig.pact_id)
                    .ok_or_else(|| SessionError::UnknownProposal(sig.pact_id.clone()))?
                    .clone();
                verify_single_signoff(&proposal, &sig, peer_role)?;
                self.signoff_queue.put_signoff(&sig)?;
                pact_id_out = Some(sig.pact_id.clone());
                self.signoffs
                    .insert((sig.pact_id.clone(), peer_role), sig.clone());
                self.ledger.append(
                    &sid,
                    "PEER_SIGNOFF_VERIFIED",
                    &json!({
                        "pact_id": sig.pact_id,
                        "role": peer_role.as_str(),
                        "operator_fp": sig.operator_fingerprint,
                    }),
                )?;
                if self.try_seal_receipt(&sig.pact_id)?.is_some() {
                    sealed = true;
                }
            } else {
                self.firewall.record_inbound_peer_payload(&payload);
                self.ledger.append(
                    &sid,
                    "FRAME_RECEIVED",
                    &json!({
                        "relay_frame_id": sf.id,
                        "seq": sf.envelope.seq,
                        "frame_type": sf.envelope.frame_type,
                    }),
                )?;
            }

            events.push(InboundEvent {
                relay_frame_id: sf.id,
                seq: sf.envelope.seq,
                frame_type: sf.envelope.frame_type,
                wrapped_payload: wrap_inbound_peer_message(&payload, &peer_fp, &sid),
                pact_id: pact_id_out,
                receipt_sealed: sealed,
            });
        }
        Ok(events)
    }

    /// SOTA Upgrade #2: Wait asynchronously for BOTH out-of-band human signoffs to complete!
    /// Checks local `SignoffQueue` (populated by `pactwire sign` in another terminal/OS user)
    /// AND long-polls the relay for the remote peer's verified `SIGNOFF`, auto-sealing `receipt.json`.
    pub async fn await_bilateral_receipt(
        &mut self,
        pact_id: &str,
        timeout_secs: f64,
    ) -> Result<BilateralReceipt, SessionError> {
        let role = self.role.ok_or(SessionError::NotPaired)?;
        if !self.proposals.contains_key(pact_id) {
            return Err(SessionError::UnknownProposal(pact_id.to_string()));
        }
        let deadline = Instant::now() + Duration::from_secs_f64(timeout_secs.max(0.1));

        loop {
            if let Some(receipt) = self.receipts.get(pact_id) {
                return Ok(receipt.clone());
            }

            // 1. Check OOB SignoffQueue for local human signoff submitted by separate `pactwire sign`
            if !self
                .sent_local_signoffs
                .get(pact_id)
                .copied()
                .unwrap_or(false)
            {
                if let Some(local_sig) = self.signoff_queue.get_signoff(pact_id, role)? {
                    if let Some(receipt) = self.submit_local_signoff(local_sig).await? {
                        return Ok(receipt);
                    }
                }
            }

            if let Some(receipt) = self.try_seal_receipt(pact_id)? {
                return Ok(receipt);
            }

            let now = Instant::now();
            if now >= deadline {
                return Err(SessionError::SignoffTimeout(pact_id.to_string()));
            }
            // Short poll interval (<= 0.35s) so local OOB SQLite signoffs AND remote relay frames both wake fast!
            let slice = deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(350))
                .as_secs_f64();
            let _ = self.poll_messages(slice).await?;
        }
    }

    fn try_seal_receipt(
        &mut self,
        pact_id: &str,
    ) -> Result<Option<BilateralReceipt>, SessionError> {
        if let Some(existing) = self.receipts.get(pact_id) {
            return Ok(Some(existing.clone()));
        }
        let Some(proposal) = self.proposals.get(pact_id).cloned() else {
            return Ok(None);
        };
        let Some(init_sig) = self
            .signoffs
            .get(&(pact_id.to_string(), PeerRole::Initiator))
            .cloned()
        else {
            return Ok(None);
        };
        let Some(resp_sig) = self
            .signoffs
            .get(&(pact_id.to_string(), PeerRole::Responder))
            .cloned()
        else {
            return Ok(None);
        };

        let receipt = seal_bilateral_receipt(proposal, init_sig, resp_sig)?;
        let receipts_dir = self.state_dir.join("receipts");
        fs::create_dir_all(&receipts_dir)?;
        let receipt_path = receipts_dir.join(format!("{pact_id}.json"));
        fs::write(
            &receipt_path,
            format!("{}\n", serde_json::to_string_pretty(&receipt)?),
        )?;

        if let Some(ch) = self.channel.as_ref() {
            self.ledger.append(
                &ch.session_id,
                "RECEIPT_SEALED",
                &json!({
                    "pact_id": pact_id,
                    "receipt_sha256": receipt.receipt_sha256,
                    "path": receipt_path.to_string_lossy(),
                }),
            )?;
        }
        self.receipts.insert(pact_id.to_string(), receipt.clone());
        Ok(Some(receipt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packs::builtin_pack;
    use crate::pact::verify_receipt;
    use crate::relay::{RelayConfig, RelayServerHandle};

    #[tokio::test]
    async fn full_oob_bilateral_signoff_flow_auto_exchanges_and_seals_identical_receipts() {
        let relay = RelayServerHandle::spawn("127.0.0.1", 0, RelayConfig::default())
            .await
            .expect("relay");
        let base =
            std::env::temp_dir().join(format!("pactwire_oob_session_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir_a = base.join("alice");
        let dir_b = base.join("bob");

        let mut alice = PactSession::open(
            &dir_a,
            &relay.url(),
            builtin_pack("freelance_sow").expect("pack"),
        )
        .expect("alice");
        let mut bob = PactSession::open(
            &dir_b,
            &relay.url(),
            builtin_pack("freelance_sow").expect("pack"),
        )
        .expect("bob");

        // Pair via blind relay
        let (invite, _mb) = alice.create_invite().await.expect("invite");
        let bob_status = bob.join_invite(&invite, 5.0).await.expect("join");
        let alice_status = alice.await_peer(5.0).await.expect("await peer");
        assert_eq!(alice_status.sas_phrase, bob_status.sas_phrase);

        // Agent cannot send forged SIGNOFF via send_message!
        assert!(matches!(
            alice.send_message(FRAME_SIGNOFF, &json!({})).await,
            Err(SessionError::SignoffFrameReserved)
        ));

        // Alice proposes SOW terms -> Bob receives proposal into his OOB SignoffQueue
        let proposal = alice
            .propose_pact(json!({
                "scope": "Rust MCP blind relay",
                "proposed_rate_usd": 6500,
                "milestone_count": 2,
                "timeline_days": 14
            }))
            .await
            .expect("propose");
        let bob_events = bob.poll_messages(2.0).await.expect("bob poll");
        assert_eq!(bob_events.len(), 1);
        assert_eq!(
            bob_events[0].pact_id.as_deref(),
            Some(proposal.pact_id.as_str())
        );

        // Spawn separate out-of-band human signers (zero access to PactSession!) writing to SignoffQueue!
        let op_a = IdentityKeypair::generate();
        let op_b = IdentityKeypair::generate();
        let pid_a = proposal.pact_id.clone();
        let pid_b = proposal.pact_id.clone();
        let dir_a_clone = dir_a.clone();
        let dir_b_clone = dir_b.clone();

        let oob_humans = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            let qa = SignoffQueue::open(&dir_a_clone.join("signoff_queue.sqlite3")).expect("qa");
            let (role_a, prop_a) = qa.get_proposal(&pid_a).expect("ga").expect("prop a");
            let sa = HumanSignoff::sign_proposal(&prop_a, role_a, &op_a).expect("sign a");
            qa.put_signoff(&sa).expect("put a");

            let qb = SignoffQueue::open(&dir_b_clone.join("signoff_queue.sqlite3")).expect("qb");
            let (role_b, prop_b) = qb.get_proposal(&pid_b).expect("gb").expect("prop b");
            let sb = HumanSignoff::sign_proposal(&prop_b, role_b, &op_b).expect("sign b");
            qb.put_signoff(&sb).expect("put b");
        });

        // Both live sessions concurrently await_bilateral_receipt() -> auto-pick up OOB signoffs,
        // exchange E2E over the blind relay, and seal identical offline-verified BilateralReceipts!
        let (rec_a, rec_b) = tokio::join!(
            alice.await_bilateral_receipt(&proposal.pact_id, 5.0),
            bob.await_bilateral_receipt(&proposal.pact_id, 5.0)
        );
        oob_humans.await.expect("oob join");

        let rec_a = rec_a.expect("alice receipt");
        let rec_b = rec_b.expect("bob receipt");
        assert_eq!(rec_a.receipt_sha256, rec_b.receipt_sha256);
        assert!(verify_receipt(&rec_a).valid);
        assert!(verify_receipt(&rec_b).valid);
        assert!(alice.ledger().verify_chain().expect("ledger a").valid);
        assert!(bob.ledger().verify_chain().expect("ledger b").valid);

        let _ = fs::remove_dir_all(&base);
        relay.shutdown().await;
    }
}
