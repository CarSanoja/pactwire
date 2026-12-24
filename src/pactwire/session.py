"""High-level E2E Pactwire peer session coordinating crypto, firewall, relay, and signoff."""

from __future__ import annotations

from typing import Any

from pactwire.crypto import (
    DIR_INIT_TO_RESP,
    DIR_RESP_TO_INIT,
    EncryptedChannel,
    HandshakePeer,
    IdentityKeypair,
    canonical_json_bytes,
    generate_invite_code,
    sha256_hex,
)
from pactwire.firewall import (
    DisclosureContract,
    DisclosureFirewall,
    FirewallDecision,
    wrap_inbound_peer_message,
)
from pactwire.ledger import AuditLedger
from pactwire.pact import (
    BilateralReceipt,
    HumanSignoff,
    PactProposal,
    seal_bilateral_receipt,
)
from pactwire.relay import RelayClient


class FirewallBlockedError(PermissionError):
    """Raised when an outbound message is blocked by the deterministic disclosure firewall."""

    def __init__(self, decision: FirewallDecision) -> None:
        self.decision = decision
        codes = ", ".join(v.code for v in decision.violations)
        super().__init__(f"Outbound message blocked by Pactwire firewall: {codes}")


class PactSession:
    """Single peer's state machine for an E2E encrypted bilateral agent negotiation."""

    def __init__(
        self,
        *,
        role: str,
        identity: IdentityKeypair,
        contract: DisclosureContract,
        relay_client: RelayClient,
        ledger: AuditLedger | None = None,
    ) -> None:
        if role not in {"initiator", "responder"}:
            raise ValueError(f"Invalid role: {role!r}")
        self.role = role
        self.identity = identity
        self.contract = contract
        self.firewall = DisclosureFirewall(contract)
        self.relay = relay_client
        self.ledger = ledger if ledger is not None else AuditLedger(":memory:")
        self._handshake: HandshakePeer | None = None
        self.channel: EncryptedChannel | None = None
        self.invite_code: str | None = None
        self.turn_count = 0
        self._last_polled_seq = 0
        self.active_proposal: PactProposal | None = None
        self.local_signoff: HumanSignoff | None = None
        self.peer_signoff: HumanSignoff | None = None

    @property
    def is_paired(self) -> bool:
        return self.channel is not None

    def create_invite(self, *, invite_code: str | None = None) -> str:
        """Initiator: generate invite code and post encrypted handshake bundle to blind relay."""
        if self.role != "initiator":
            raise ValueError("Only initiator can call create_invite().")
        code = invite_code or generate_invite_code()
        self.invite_code = code
        self._handshake = HandshakePeer(
            role="initiator",
            invite_code=code,
            identity=self.identity,
            manifest_sha256=self.contract.manifest_sha256(),
        )
        bundle = self._handshake.create_bundle()
        self.relay.post_handshake(self._handshake.mailbox_id, bundle)
        self.ledger.append(
            "invite_created",
            {
                "mailbox_id": self._handshake.mailbox_id,
                "manifest_sha256": self.contract.manifest_sha256(),
            },
            session_id=self._handshake.mailbox_id[:16],
        )
        return code

    def await_peer(self, *, wait_seconds: float = 5.0) -> EncryptedChannel:
        """Initiator: wait for responder's handshake bundle and complete E2E channel."""
        if self._handshake is None or self.role != "initiator":
            raise ValueError("Call create_invite() before await_peer().")
        peer_bundle = self.relay.get_handshake(
            self._handshake.mailbox_id, "responder", wait_seconds=wait_seconds
        )
        if peer_bundle is None:
            raise TimeoutError("Timed out waiting for peer to join invite.")
        self.channel = self._handshake.complete(peer_bundle)
        self.ledger.append(
            "session_paired",
            {
                "role": self.role,
                "sas_phrase": self.channel.sas_phrase,
                "peer_fingerprint": self.channel.peer_fingerprint,
                "transcript_hash": self.channel.transcript_hash,
            },
            session_id=self.channel.session_id,
        )
        return self.channel

    def join_invite(self, invite_code: str, *, wait_seconds: float = 5.0) -> EncryptedChannel:
        """Responder: join initiator's invite code and establish forward-secret E2E channel."""
        if self.role != "responder":
            raise ValueError("Only responder can call join_invite().")
        self.invite_code = invite_code
        self._handshake = HandshakePeer(
            role="responder",
            invite_code=invite_code,
            identity=self.identity,
            manifest_sha256=self.contract.manifest_sha256(),
        )
        bundle = self._handshake.create_bundle()
        self.relay.post_handshake(self._handshake.mailbox_id, bundle)
        peer_bundle = self.relay.get_handshake(
            self._handshake.mailbox_id, "initiator", wait_seconds=wait_seconds
        )
        if peer_bundle is None:
            raise TimeoutError("Initiator handshake bundle not found on blind relay.")
        self.channel = self._handshake.complete(peer_bundle)
        self.ledger.append(
            "session_paired",
            {
                "role": self.role,
                "sas_phrase": self.channel.sas_phrase,
                "peer_fingerprint": self.channel.peer_fingerprint,
                "transcript_hash": self.channel.transcript_hash,
            },
            session_id=self.channel.session_id,
        )
        return self.channel

    def _require_channel(self) -> EncryptedChannel:
        if self.channel is None:
            raise RuntimeError("Session is not paired yet.")
        return self.channel

    def send(self, frame_type: str, payload: dict[str, Any]) -> int:
        """Inspect outbound payload with DisclosureFirewall, then encrypt and relay."""
        chan = self._require_channel()
        next_turn = self.turn_count + (0 if frame_type in {"SIGNOFF", "ABORT"} else 1)
        decision = self.firewall.inspect_outbound(frame_type, payload, current_turn=next_turn)
        if not decision.allowed:
            self.ledger.append(
                "outbound_firewall_blocked",
                {"frame_type": frame_type, **decision.to_dict()},
                session_id=chan.session_id,
            )
            raise FirewallBlockedError(decision)

        envelope = chan.encrypt_frame(frame_type, payload)
        self.relay.post_frame(chan.mailbox_id, envelope)
        self.turn_count = next_turn
        self.ledger.append(
            "frame_sent",
            {
                "frame_type": frame_type,
                "seq": envelope.seq,
                "payload_sha256": sha256_hex(canonical_json_bytes(payload)),
            },
            session_id=chan.session_id,
        )
        return envelope.seq

    def propose_pact(self, terms: dict[str, Any]) -> PactProposal:
        """Validate terms through DisclosureFirewall, send PROPOSE_PACT, and record proposal."""
        chan = self._require_channel()
        # Validate candidate terms via DisclosureFirewall before generating proposal!
        decision = self.firewall.inspect_outbound(
            "PROPOSE_PACT", terms, current_turn=self.turn_count + 1
        )
        if not decision.allowed:
            self.ledger.append(
                "outbound_firewall_blocked",
                {"frame_type": "PROPOSE_PACT", **decision.to_dict()},
                session_id=chan.session_id,
            )
            raise FirewallBlockedError(decision)

        proposal = PactProposal.create(
            session_id=chan.session_id,
            transcript_hash=chan.transcript_hash,
            terms=terms,
            proposed_by_role=self.role,
        )
        envelope = chan.encrypt_frame(
            "PROPOSE_PACT",
            {"pact_id": proposal.pact_id, "terms": proposal.terms},
        )
        self.relay.post_frame(chan.mailbox_id, envelope)
        self.turn_count += 1
        self.active_proposal = proposal
        self.local_signoff = None
        self.peer_signoff = None
        self.ledger.append(
            "pact_proposed",
            {
                "pact_id": proposal.pact_id,
                "pact_sha256": proposal.pact_sha256,
                "terms_sha256": proposal.terms_sha256,
            },
            session_id=chan.session_id,
        )
        return proposal

    def poll(self, *, wait_seconds: float = 0.0) -> list[dict[str, Any]]:
        """Poll and verify encrypted peer frames, returning untrusted-tagged envelopes."""
        chan = self._require_channel()
        recv_dir = DIR_RESP_TO_INIT if self.role == "initiator" else DIR_INIT_TO_RESP
        envelopes = self.relay.poll_frames(
            chan.mailbox_id,
            recv_dir,
            after_seq=self._last_polled_seq,
            wait_seconds=wait_seconds,
        )
        results: list[dict[str, Any]] = []
        for env in envelopes:
            payload = chan.decrypt_frame(env)
            self._last_polled_seq = env.seq

            if env.frame_type == "PROPOSE_PACT":
                terms = payload.get("terms")
                pact_id = str(payload.get("pact_id", ""))
                if isinstance(terms, dict) and pact_id:
                    peer_role = "responder" if self.role == "initiator" else "initiator"
                    self.active_proposal = PactProposal.create(
                        session_id=chan.session_id,
                        transcript_hash=chan.transcript_hash,
                        terms=terms,
                        proposed_by_role=peer_role,
                        pact_id=pact_id,
                    )
                    self.local_signoff = None
                    self.peer_signoff = None
            elif env.frame_type == "SIGNOFF":
                peer_role = "responder" if self.role == "initiator" else "initiator"
                self.peer_signoff = HumanSignoff(
                    pact_id=str(payload["pact_id"]),
                    pact_sha256=str(payload["pact_sha256"]),
                    signer_role=peer_role,
                    signer_pub_hex=str(payload["signer_pub_hex"]),
                    signature_hex=str(payload["signature_hex"]),
                    signed_at=str(payload["signed_at"]),
                )

            self.ledger.append(
                "frame_received",
                {"frame_type": env.frame_type, "seq": env.seq},
                session_id=chan.session_id,
            )
            results.append(
                wrap_inbound_peer_message(
                    session_id=chan.session_id,
                    peer_fingerprint=chan.peer_fingerprint,
                    seq=env.seq,
                    frame_type=env.frame_type,
                    payload=payload,
                )
            )
        return results

    def human_sign_pact(self, operator_key: IdentityKeypair) -> HumanSignoff:
        """Sign the active PactProposal with the human's separate Ed25519 operator key."""
        chan = self._require_channel()
        if self.active_proposal is None:
            raise ValueError("No active PactProposal to sign.")
        if operator_key.public_hex == self.identity.public_hex:
            raise ValueError(
                "Human operator signing key MUST be separate from the agent's node identity key."
            )
        signoff = HumanSignoff.sign(
            self.active_proposal,
            signer_role=self.role,
            operator_key=operator_key,
        )
        self.send(
            "SIGNOFF",
            {
                "pact_id": signoff.pact_id,
                "pact_sha256": signoff.pact_sha256,
                "signer_pub_hex": signoff.signer_pub_hex,
                "signature_hex": signoff.signature_hex,
                "signed_at": signoff.signed_at,
            },
        )
        self.local_signoff = signoff
        self.ledger.append(
            "human_signed_pact",
            {
                "pact_id": signoff.pact_id,
                "signer_role": signoff.signer_role,
                "signer_pub_hex": signoff.signer_pub_hex[:16],
            },
            session_id=chan.session_id,
        )
        return signoff

    def finalize_receipt(self) -> BilateralReceipt:
        """Seal and verify the offline-verifiable BilateralReceipt once both humans sign."""
        chan = self._require_channel()
        if self.active_proposal is None:
            raise ValueError("No active pact proposal.")
        if self.local_signoff is None or self.peer_signoff is None:
            raise ValueError("Both initiator and responder human signoffs are required.")
        if self.role == "initiator":
            init_node, resp_node = chan.local_identity_pub_hex, chan.peer_identity_pub_hex
            init_sig, resp_sig = self.local_signoff, self.peer_signoff
        else:
            init_node, resp_node = chan.peer_identity_pub_hex, chan.local_identity_pub_hex
            init_sig, resp_sig = self.peer_signoff, self.local_signoff
        receipt = seal_bilateral_receipt(
            self.active_proposal,
            initiator_node_pub_hex=init_node,
            responder_node_pub_hex=resp_node,
            initiator_signoff=init_sig,
            responder_signoff=resp_sig,
        )
        self.ledger.append(
            "receipt_sealed",
            {"pact_id": receipt.pact_id, "pact_sha256": receipt.pact_sha256},
            session_id=chan.session_id,
        )
        return receipt
