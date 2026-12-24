"""Bilateral Ed25519 human-signed pact proposals and offline-verifiable receipts."""

from __future__ import annotations

import hmac
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from pactwire.crypto import (
    PROTOCOL_VERSION,
    IdentityKeypair,
    canonical_json_bytes,
    sha256_hex,
    verify_ed25519_signature,
)


def compute_pact_sha256(
    *,
    pact_id: str,
    session_id: str,
    transcript_hash: str,
    terms_sha256: str,
) -> str:
    """Compute canonical digest binding pact terms to exact E2E session transcript."""
    raw = (
        f"{PROTOCOL_VERSION}|pact|{pact_id}|{session_id}|{transcript_hash}|{terms_sha256}"
    ).encode("ascii")
    return sha256_hex(raw)


def _signoff_message(pact_sha256: str, signer_role: str) -> bytes:
    return f"{PROTOCOL_VERSION}|signoff|{pact_sha256}|{signer_role}".encode("ascii")


@dataclass(frozen=True)
class PactProposal:
    """Candidate bilateral agreement proposed by agents, awaiting dual human signoff."""

    pact_id: str
    session_id: str
    transcript_hash: str
    terms: dict[str, Any]
    terms_sha256: str
    pact_sha256: str
    proposed_by_role: str
    proposed_at: str

    @classmethod
    def create(
        cls,
        *,
        session_id: str,
        transcript_hash: str,
        terms: dict[str, Any],
        proposed_by_role: str,
        pact_id: str | None = None,
    ) -> PactProposal:
        pid = pact_id or f"PACT-{secrets.token_hex(6).upper()}"
        t_hash = sha256_hex(canonical_json_bytes(terms))
        p_hash = compute_pact_sha256(
            pact_id=pid,
            session_id=session_id,
            transcript_hash=transcript_hash,
            terms_sha256=t_hash,
        )
        return cls(
            pact_id=pid,
            session_id=session_id,
            transcript_hash=transcript_hash,
            terms=dict(terms),
            terms_sha256=t_hash,
            pact_sha256=p_hash,
            proposed_by_role=proposed_by_role,
            proposed_at=datetime.now(timezone.utc).isoformat(),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "pact_id": self.pact_id,
            "session_id": self.session_id,
            "transcript_hash": self.transcript_hash,
            "terms": self.terms,
            "terms_sha256": self.terms_sha256,
            "pact_sha256": self.pact_sha256,
            "proposed_by_role": self.proposed_by_role,
            "proposed_at": self.proposed_at,
        }


@dataclass(frozen=True)
class HumanSignoff:
    """Single party's Ed25519 human approval over a canonical PactProposal."""

    pact_id: str
    pact_sha256: str
    signer_role: str
    signer_pub_hex: str
    signature_hex: str
    signed_at: str

    @classmethod
    def sign(
        cls,
        proposal: PactProposal,
        *,
        signer_role: str,
        operator_key: IdentityKeypair,
    ) -> HumanSignoff:
        if signer_role not in {"initiator", "responder"}:
            raise ValueError(f"Invalid signer_role: {signer_role!r}")
        sig_hex = operator_key.sign_hex(_signoff_message(proposal.pact_sha256, signer_role))
        return cls(
            pact_id=proposal.pact_id,
            pact_sha256=proposal.pact_sha256,
            signer_role=signer_role,
            signer_pub_hex=operator_key.public_hex,
            signature_hex=sig_hex,
            signed_at=datetime.now(timezone.utc).isoformat(),
        )

    def to_dict(self) -> dict[str, str]:
        return {
            "pact_id": self.pact_id,
            "pact_sha256": self.pact_sha256,
            "signer_role": self.signer_role,
            "signer_pub_hex": self.signer_pub_hex,
            "signature_hex": self.signature_hex,
            "signed_at": self.signed_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> HumanSignoff:
        return cls(
            pact_id=str(data["pact_id"]),
            pact_sha256=str(data["pact_sha256"]),
            signer_role=str(data["signer_role"]),
            signer_pub_hex=str(data["signer_pub_hex"]),
            signature_hex=str(data["signature_hex"]),
            signed_at=str(data["signed_at"]),
        )


@dataclass(frozen=True)
class BilateralReceipt:
    """Self-contained, offline-verifiable Ed25519 bilateral agreement receipt."""

    pact_id: str
    session_id: str
    transcript_hash: str
    terms: dict[str, Any]
    terms_sha256: str
    pact_sha256: str
    initiator_node_pub_hex: str
    responder_node_pub_hex: str
    initiator_signoff: HumanSignoff
    responder_signoff: HumanSignoff
    sealed_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "protocol": PROTOCOL_VERSION,
            "pact_id": self.pact_id,
            "session_id": self.session_id,
            "transcript_hash": self.transcript_hash,
            "terms": self.terms,
            "terms_sha256": self.terms_sha256,
            "pact_sha256": self.pact_sha256,
            "initiator_node_pub_hex": self.initiator_node_pub_hex,
            "responder_node_pub_hex": self.responder_node_pub_hex,
            "initiator_signoff": self.initiator_signoff.to_dict(),
            "responder_signoff": self.responder_signoff.to_dict(),
            "sealed_at": self.sealed_at,
        }


def seal_bilateral_receipt(
    proposal: PactProposal,
    *,
    initiator_node_pub_hex: str,
    responder_node_pub_hex: str,
    initiator_signoff: HumanSignoff,
    responder_signoff: HumanSignoff,
) -> BilateralReceipt:
    """Validate both human Ed25519 signatures and seal a BilateralReceipt."""
    receipt = BilateralReceipt(
        pact_id=proposal.pact_id,
        session_id=proposal.session_id,
        transcript_hash=proposal.transcript_hash,
        terms=dict(proposal.terms),
        terms_sha256=proposal.terms_sha256,
        pact_sha256=proposal.pact_sha256,
        initiator_node_pub_hex=initiator_node_pub_hex,
        responder_node_pub_hex=responder_node_pub_hex,
        initiator_signoff=initiator_signoff,
        responder_signoff=responder_signoff,
        sealed_at=datetime.now(timezone.utc).isoformat(),
    )
    ok, reason = verify_receipt(receipt.to_dict())
    if not ok:
        raise ValueError(f"Cannot seal invalid bilateral receipt: {reason}")
    return receipt


def verify_receipt(data: dict[str, Any]) -> tuple[bool, str]:
    """Verify a BilateralReceipt completely offline (zero network, zero private keys)."""
    required = (
        "schema_version",
        "protocol",
        "pact_id",
        "session_id",
        "transcript_hash",
        "terms",
        "terms_sha256",
        "pact_sha256",
        "initiator_signoff",
        "responder_signoff",
    )
    for key in required:
        if key not in data:
            return (False, f"Missing required field '{key}'.")

    if data["schema_version"] != 1 or data["protocol"] != PROTOCOL_VERSION:
        return (False, "Unsupported receipt schema or protocol version.")
    if not isinstance(data["terms"], dict):
        return (False, "Receipt 'terms' must be a JSON object.")

    pact_id = str(data["pact_id"])
    session_id = str(data["session_id"])
    transcript_hash = str(data["transcript_hash"])

    recomputed_terms_sha = sha256_hex(canonical_json_bytes(data["terms"]))
    if not hmac.compare_digest(recomputed_terms_sha, str(data["terms_sha256"])):
        return (False, "Terms tampered: terms_sha256 mismatch.")

    recomputed_pact_sha = compute_pact_sha256(
        pact_id=pact_id,
        session_id=session_id,
        transcript_hash=transcript_hash,
        terms_sha256=recomputed_terms_sha,
    )
    if not hmac.compare_digest(recomputed_pact_sha, str(data["pact_sha256"])):
        return (False, "Pact header tampered: pact_sha256 mismatch.")

    try:
        init_sig = HumanSignoff.from_dict(data["initiator_signoff"])
        resp_sig = HumanSignoff.from_dict(data["responder_signoff"])
    except (KeyError, TypeError, ValueError) as exc:
        return (False, f"Malformed signoff block: {exc}")

    if init_sig.signer_role != "initiator" or resp_sig.signer_role != "responder":
        return (False, "Signoff role mismatch.")
    if init_sig.pact_id != pact_id or resp_sig.pact_id != pact_id:
        return (False, "Cross-pact signoff replay detected.")
    if not hmac.compare_digest(
        init_sig.pact_sha256, recomputed_pact_sha
    ) or not hmac.compare_digest(resp_sig.pact_sha256, recomputed_pact_sha):
        return (False, "Signoff pact_sha256 mismatch.")
    if hmac.compare_digest(init_sig.signer_pub_hex, resp_sig.signer_pub_hex):
        return (False, "Self-signing rejected: initiator and responder signers must be distinct.")

    init_ok = verify_ed25519_signature(
        init_sig.signer_pub_hex,
        _signoff_message(recomputed_pact_sha, "initiator"),
        init_sig.signature_hex,
    )
    if not init_ok:
        return (False, "Initiator Ed25519 signature verification failed.")

    resp_ok = verify_ed25519_signature(
        resp_sig.signer_pub_hex,
        _signoff_message(recomputed_pact_sha, "responder"),
        resp_sig.signature_hex,
    )
    if not resp_ok:
        return (False, "Responder Ed25519 signature verification failed.")

    return (
        True,
        f"Verified bilateral Ed25519 receipt {pact_id} (pact_sha256={recomputed_pact_sha[:12]}).",
    )
