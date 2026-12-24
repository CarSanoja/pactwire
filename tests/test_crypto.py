"""Cryptographic and adversarial unit tests for Pactwire E2E handshake & framing."""

from __future__ import annotations

import base64
from pathlib import Path

import pytest

from pactwire.crypto import (
    CryptoProtocolError,
    EncryptedChannel,
    HandshakeBundle,
    HandshakePeer,
    IdentityKeypair,
    WireEnvelope,
    derive_mailbox_id,
    generate_invite_code,
    sha256_hex,
    verify_ed25519_signature,
)


def _pair_channels(
    *,
    code: str | None = None,
    alice_id: IdentityKeypair | None = None,
    bob_id: IdentityKeypair | None = None,
) -> tuple[HandshakePeer, HandshakePeer, EncryptedChannel, EncryptedChannel]:
    invite = code or generate_invite_code()
    a_id = alice_id or IdentityKeypair.generate()
    b_id = bob_id or IdentityKeypair.generate()
    a_man = sha256_hex(b"alice-manifest")
    b_man = sha256_hex(b"bob-manifest")

    alice_hs = HandshakePeer(
        role="initiator", invite_code=invite, identity=a_id, manifest_sha256=a_man
    )
    bob_hs = HandshakePeer(
        role="responder", invite_code=invite, identity=b_id, manifest_sha256=b_man
    )
    a_bundle = alice_hs.create_bundle()
    b_bundle = bob_hs.create_bundle()
    a_chan = alice_hs.complete(b_bundle)
    b_chan = bob_hs.complete(a_bundle)
    return alice_hs, bob_hs, a_chan, b_chan


def test_identity_keypair_persistence_and_signature_verification(tmp_path: Path) -> None:
    key_file = tmp_path / "identity.key"
    kp1 = IdentityKeypair.load_or_create(key_file)
    kp2 = IdentityKeypair.load_or_create(key_file)
    assert kp1.public_hex == kp2.public_hex
    assert kp1.fingerprint == kp2.fingerprint
    assert (key_file.stat().st_mode & 0o777) == 0o600

    sig = kp1.sign_hex(b"bilateral-pact-canonical")
    assert verify_ed25519_signature(kp1.public_hex, b"bilateral-pact-canonical", sig) is True
    assert verify_ed25519_signature(kp1.public_hex, b"tampered-pact", sig) is False
    assert (
        verify_ed25519_signature(kp1.public_hex, b"bilateral-pact-canonical", "deadbeef") is False
    )


def test_e2e_handshake_matching_sas_and_bidirectional_encryption() -> None:
    code = generate_invite_code()
    alice_hs, bob_hs, a_chan, b_chan = _pair_channels(code=code)

    # Mailbox ID is opaque hex and does not leak invite words or pairing secret
    mailbox = derive_mailbox_id(code)
    for part in code.split("-")[1:]:
        assert part not in mailbox

    assert a_chan.session_id == b_chan.session_id
    assert a_chan.transcript_hash == b_chan.transcript_hash
    assert a_chan.sas_phrase == b_chan.sas_phrase
    assert a_chan.peer_fingerprint == b_chan.local_fingerprint

    # Forward secrecy: ephemeral private keys destroyed immediately after completion
    with pytest.raises(CryptoProtocolError, match="already"):
        alice_hs.create_bundle()
    with pytest.raises(CryptoProtocolError, match="already"):
        bob_hs.create_bundle()

    # Bidirectional encrypted frames
    env1 = a_chan.encrypt_frame("OFFER", {"budget_usd": 1800, "slot": "Tue 14:00 UTC"})
    assert "1800" not in env1.ciphertext_b64
    assert "Tue" not in env1.ciphertext_b64
    assert b_chan.decrypt_frame(env1) == {"budget_usd": 1800, "slot": "Tue 14:00 UTC"}

    env2 = b_chan.encrypt_frame("COUNTER", {"budget_usd": 2000})
    assert a_chan.decrypt_frame(env2) == {"budget_usd": 2000}


def test_adversarial_mitm_wrong_code_reflection_replay_reordering_and_bitflip() -> None:
    code = generate_invite_code()
    wrong_code = generate_invite_code()
    a_id = IdentityKeypair.generate()
    b_id = IdentityKeypair.generate()
    mitm_id = IdentityKeypair.generate()

    # 1. Active MITM with wrong invite code cannot forge handshake bundle
    alice_hs = HandshakePeer(
        role="initiator",
        invite_code=code,
        identity=a_id,
        manifest_sha256=sha256_hex(b"a"),
    )
    mitm_hs = HandshakePeer(
        role="responder",
        invite_code=wrong_code,
        identity=mitm_id,
        manifest_sha256=sha256_hex(b"m"),
    )
    forged = HandshakeBundle(
        role="responder",
        mailbox_id=alice_hs.mailbox_id,
        ciphertext_b64=mitm_hs.create_bundle().ciphertext_b64,
    )
    with pytest.raises(CryptoProtocolError, match=r"MITM|authentication"):
        alice_hs.complete(forged)

    # 2. Handshake role reflection (relay echoes Alice's bundle back to Alice)
    a_bundle = alice_hs.create_bundle()
    with pytest.raises(CryptoProtocolError, match="reflection"):
        alice_hs.complete(a_bundle)

    # Establish valid channels to test frame attacks
    _, _, a_chan, b_chan = _pair_channels(code=code, alice_id=a_id, bob_id=b_id)
    f1 = a_chan.encrypt_frame("OFFER", {"step": 1})
    f2 = a_chan.encrypt_frame("OFFER", {"step": 2})

    # 3. Frame reflection (Alice receives her own frame back)
    with pytest.raises(CryptoProtocolError, match="direction"):
        a_chan.decrypt_frame(f1)

    # 4. Out-of-order / dropped frame (deliver f2 before f1)
    with pytest.raises(CryptoProtocolError, match="out-of-order"):
        b_chan.decrypt_frame(f2)

    # 5. Bit-flip tampering on ciphertext
    raw_ct = bytearray(base64.b64decode(f1.ciphertext_b64))
    raw_ct[0] ^= 0x01
    tampered_ct = WireEnvelope(
        direction=f1.direction,
        seq=f1.seq,
        frame_type=f1.frame_type,
        ciphertext_b64=base64.b64encode(bytes(raw_ct)).decode("ascii"),
    )
    with pytest.raises(CryptoProtocolError, match="tampered"):
        b_chan.decrypt_frame(tampered_ct)

    # 6. AAD frame_type substitution attack
    tampered_type = WireEnvelope(
        direction=f1.direction,
        seq=f1.seq,
        frame_type="SIGNOFF",
        ciphertext_b64=f1.ciphertext_b64,
    )
    with pytest.raises(CryptoProtocolError, match="tampered"):
        b_chan.decrypt_frame(tampered_type)

    # Legitimate delivery of f1 succeeds, then replay of f1 fails
    assert b_chan.decrypt_frame(f1) == {"step": 1}
    with pytest.raises(CryptoProtocolError, match="Replay"):
        b_chan.decrypt_frame(f1)
    assert b_chan.decrypt_frame(f2) == {"step": 2}
