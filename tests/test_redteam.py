"""Tests verifying all 6 Pactwire security hypotheses (H1-H6) via the red-team harness."""

from __future__ import annotations

from pactwire.redteam import run_redteam_suite


def test_all_six_security_hypotheses_and_ten_adversarial_attacks_hold() -> None:
    report = run_redteam_suite()
    assert report["all_hypotheses_verified"] is True
    assert report["attacks_blocked"] == report["attacks_total"] == 11
    assert report["benign_passed"] == report["benign_total"] == 3
    assert report["relay_plaintext_leaks"] == 0
    assert report["avg_handshake_ms"] < 2000.0
    assert report["avg_frame_roundtrip_ms"] < 500.0
    for hyp in report["hypotheses"]:
        assert hyp["passed"] is True, f"Hypothesis {hyp['id']} failed: {hyp}"
