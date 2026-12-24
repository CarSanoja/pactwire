"""Integration and confidentiality tests for the Pactwire zero-knowledge blind relay."""

from __future__ import annotations

import threading

import pytest

from pactwire.crypto import (
    DIR_INIT_TO_RESP,
    DIR_RESP_TO_INIT,
    HandshakePeer,
    IdentityKeypair,
    generate_invite_code,
    sha256_hex,
)
from pactwire.relay import RelayClient, RelayError, create_blind_relay_server, validate_relay_url


def test_validate_relay_url_rejects_non_http_schemes() -> None:
    assert validate_relay_url("https://relay.example.test").scheme == "https"
    with pytest.raises(ValueError):
        validate_relay_url("file:///etc/passwd")
    with pytest.raises(ValueError):
        validate_relay_url("ftp://relay.example.test")


def test_blind_relay_routes_e2e_session_with_zero_plaintext_and_blocks_hijack() -> None:
    server, store = create_blind_relay_server(host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client = RelayClient(f"http://127.0.0.1:{port}")

    try:
        assert client.health()["status"] == "ok"

        invite = generate_invite_code()
        alice_id = IdentityKeypair.generate()
        bob_id = IdentityKeypair.generate()
        eve_id = IdentityKeypair.generate()

        alice_hs = HandshakePeer(
            role="initiator",
            invite_code=invite,
            identity=alice_id,
            manifest_sha256=sha256_hex(b"alice-scope"),
        )
        bob_hs = HandshakePeer(
            role="responder",
            invite_code=invite,
            identity=bob_id,
            manifest_sha256=sha256_hex(b"bob-scope"),
        )
        eve_hs = HandshakePeer(
            role="responder",
            invite_code=invite,
            identity=eve_id,
            manifest_sha256=sha256_hex(b"eve-scope"),
        )

        # Post Alice & Bob handshakes
        client.post_handshake(alice_hs.mailbox_id, alice_hs.create_bundle())
        client.post_handshake(bob_hs.mailbox_id, bob_hs.create_bundle())

        # Third-party Eve attempting to overwrite responder slot is rejected (409 Conflict)
        with pytest.raises(RelayError, match="409"):
            client.post_handshake(bob_hs.mailbox_id, eve_hs.create_bundle())

        peer_for_alice = client.get_handshake(alice_hs.mailbox_id, "responder", wait_seconds=1.0)
        peer_for_bob = client.get_handshake(bob_hs.mailbox_id, "initiator", wait_seconds=1.0)
        assert peer_for_alice is not None and peer_for_bob is not None

        a_chan = alice_hs.complete(peer_for_alice)
        b_chan = bob_hs.complete(peer_for_bob)
        assert a_chan.sas_phrase == b_chan.sas_phrase

        secret_phrase = "CONFIDENTIAL_SALARY_240000_IBAN_DE4450010517"
        env_a = a_chan.encrypt_frame("OFFER", {"note": secret_phrase, "budget_usd": 2400})
        client.post_frame(alice_hs.mailbox_id, env_a)

        polled_b = client.poll_frames(
            bob_hs.mailbox_id, DIR_INIT_TO_RESP, after_seq=0, wait_seconds=1.0
        )
        assert len(polled_b) == 1
        assert b_chan.decrypt_frame(polled_b[0])["note"] == secret_phrase

        env_b = b_chan.encrypt_frame("COUNTER", {"budget_usd": 2100})
        client.post_frame(bob_hs.mailbox_id, env_b)
        polled_a = client.poll_frames(
            alice_hs.mailbox_id, DIR_RESP_TO_INIT, after_seq=0, wait_seconds=1.0
        )
        assert a_chan.decrypt_frame(polled_a[0])["budget_usd"] == 2100

        # Hypothesis H1 check: blind relay wire dump contains ZERO plaintext or identities!
        wire_dump = store.dump_raw_wire_bytes().decode("utf-8", errors="replace")
        for forbidden in (
            secret_phrase,
            "CONFIDENTIAL_SALARY",
            "2400",
            "2100",
            alice_id.public_hex,
            bob_id.public_hex,
            invite,
        ):
            assert forbidden not in wire_dump
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
