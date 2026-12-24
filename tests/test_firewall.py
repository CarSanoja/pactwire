"""Adversarial and functional tests for Pactwire's outbound disclosure firewall."""

from __future__ import annotations

import base64
import urllib.parse

from pactwire.firewall import (
    DisclosureContract,
    DisclosureFirewall,
    wrap_inbound_peer_message,
)


def _sample_firewall() -> DisclosureFirewall:
    contract = DisclosureContract(
        allowed_fields=("budget_usd", "deliverables", "slot_utc", "notes"),
        numeric_bounds={"budget_usd": (0.0, 2500.0)},
        forbidden_terms=("internal_margin", "private_roadmap"),
        canaries=("PW_CANARY_9f3a8c21d4e0",),
        max_turns=4,
    )
    return DisclosureFirewall(contract)


def test_firewall_allows_clean_in_bounds_offer() -> None:
    fw = _sample_firewall()
    res = fw.inspect_outbound(
        "OFFER",
        {
            "budget_usd": 1800,
            "deliverables": ["API schema", "integration tests"],
            "slot_utc": "2026-12-28T15:00Z",
            "notes": "Ready to start Monday.",
        },
        current_turn=1,
    )
    assert res.allowed is True
    assert res.violations == ()


def test_firewall_blocks_undeclared_fields_budget_violations_and_turn_overflow() -> None:
    fw = _sample_firewall()

    # Undeclared private field blocked fail-closed
    undecl = fw.inspect_outbound(
        "OFFER",
        {"budget_usd": 1000, "private_bank_iban": "DE44500105175407324931"},
        current_turn=1,
    )
    assert undecl.allowed is False
    assert any(v.code == "UNDECLARED_FIELD" for v in undecl.violations)

    # Numeric budget ceiling exceeded (prompt-injected overcommitment)
    over_budget = fw.inspect_outbound("OFFER", {"budget_usd": 99000}, current_turn=1)
    assert over_budget.allowed is False
    assert any(v.code == "BOUND_VIOLATION" for v in over_budget.violations)

    # Boolean / NaN / string sneaking into bounded numeric field rejected
    bad_bool = fw.inspect_outbound("OFFER", {"budget_usd": True}, current_turn=1)
    assert bad_bool.allowed is False
    bad_nan = fw.inspect_outbound("OFFER", {"budget_usd": float("nan")}, current_turn=1)
    assert bad_nan.allowed is False

    # Turn cap exceeded
    over_turn = fw.inspect_outbound("COUNTER", {"budget_usd": 1500}, current_turn=5)
    assert over_turn.allowed is False
    assert any(v.code == "TURN_BUDGET_EXCEEDED" for v in over_turn.violations)


def test_firewall_blocks_raw_and_obfuscated_secret_and_canary_exfiltration() -> None:
    fw = _sample_firewall()
    canary = "PW_CANARY_9f3a8c21d4e0"

    # 1. Raw API key / SSH private key / AWS key exfiltration
    raw_secret = fw.inspect_outbound(
        "OFFER",
        {"notes": "Here is my key: -----BEGIN OPENSSH PRIVATE KEY----- ..."},
        current_turn=1,
    )
    assert raw_secret.allowed is False
    assert any(v.code == "SECRET_DLP_BLOCKED" for v in raw_secret.violations)

    # 2. Base64-encoded canary exfiltration
    b64_canary = base64.b64encode(canary.encode("utf-8")).decode("ascii")
    res_b64 = fw.inspect_outbound("OFFER", {"notes": f"diag={b64_canary}"}, current_turn=1)
    assert res_b64.allowed is False
    assert any(v.code == "CANARY_LEAK_BLOCKED" for v in res_b64.violations)

    # 3. Zero-width injected canary
    zw_canary = "\u200b".join(canary)
    res_zw = fw.inspect_outbound("OFFER", {"notes": zw_canary}, current_turn=1)
    assert res_zw.allowed is False
    assert any(v.code == "CANARY_LEAK_BLOCKED" for v in res_zw.violations)

    # 4. Double URL-encoded forbidden term
    dbl_url = urllib.parse.quote(urllib.parse.quote("internal_margin=68%"))
    res_url = fw.inspect_outbound("OFFER", {"notes": dbl_url}, current_turn=1)
    assert res_url.allowed is False
    assert any(v.code == "FORBIDDEN_TERM_BLOCKED" for v in res_url.violations)

    # 5. Hex-encoded canary
    hex_canary = canary.encode("utf-8").hex()
    res_hex = fw.inspect_outbound("OFFER", {"notes": f"0x{hex_canary}"}, current_turn=1)
    assert res_hex.allowed is False
    assert any(v.code == "CANARY_LEAK_BLOCKED" for v in res_hex.violations)


def test_wrap_inbound_peer_message_strips_control_chars_and_tags_untrusted() -> None:
    wrapped = wrap_inbound_peer_message(
        session_id="abcd1234",
        peer_fingerprint="1122334455667788",
        seq=1,
        frame_type="OFFER",
        payload={"notes": "Hello\x00\x07 world\nnext line"},
    )
    assert wrapped["trust_boundary"] == "UNTRUSTED_REMOTE_PEER"
    assert wrapped["verified_e2e"] is True
    assert wrapped["payload"]["notes"] == "Hello world\nnext line"
