"""CLI, offline receipt verify/sign, audit anchor, and interactive workbench UI tests."""

from __future__ import annotations

import json
import threading
import urllib.request
from pathlib import Path

import pytest

from pactwire.cli import main
from pactwire.ledger import AuditLedger
from pactwire.pact import PactProposal
from pactwire.ui import create_workbench_server


def test_cli_demo_redteam_verify_sign_and_audit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    receipt_file = tmp_path / "receipt.json"
    assert main(["demo", "--out", str(receipt_file)]) == 0
    out_demo = capsys.readouterr().out
    assert "BLOCKED pre-encryption" in out_demo
    assert "0 plaintext/identity leaks" in out_demo
    assert receipt_file.exists()

    assert main(["verify", "--file", str(receipt_file)]) == 0
    assert "VALID RECEIPT:" in capsys.readouterr().out

    # Tamper receipt on disk -> CLI verify must exit 1
    tampered = json.loads(receipt_file.read_text("utf-8"))
    tampered["terms"]["budget_usd"] = 99999
    tampered_file = tmp_path / "tampered.json"
    tampered_file.write_text(json.dumps(tampered), encoding="utf-8")
    assert main(["verify", "--file", str(tampered_file)]) == 1
    assert "INVALID RECEIPT:" in capsys.readouterr().out

    # Red-team CLI JSON & human table
    assert main(["redteam", "--json"]) == 0
    rt_data = json.loads(capsys.readouterr().out)
    assert rt_data["all_hypotheses_verified"] is True
    assert main(["redteam"]) == 0
    assert "0% ASR" in capsys.readouterr().out

    # Out-of-band human sign CLI
    proposal = PactProposal.create(
        session_id="abcd1234",
        transcript_hash="a" * 64,
        terms={"budget_usd": 1500},
        proposed_by_role="initiator",
    )
    prop_file = tmp_path / "proposal.json"
    prop_file.write_text(json.dumps(proposal.to_dict()), encoding="utf-8")
    sig_out = tmp_path / "signoff.json"
    assert (
        main(
            [
                "sign",
                "--proposal",
                str(prop_file),
                "--role",
                "initiator",
                "--operator-key",
                str(tmp_path / "op.key"),
                "--out",
                str(sig_out),
            ]
        )
        == 0
    )
    assert sig_out.exists()

    # Ledger verify & anchor CLI
    db_file = tmp_path / "audit.db"
    ledger = AuditLedger(db_file)
    ledger.append("session_paired", {"sas": "amber-falcon-prism-delta"}, session_id="s1")
    ledger.close()
    anchor_file = tmp_path / "anchor.json"
    assert main(["audit", "verify", "--db", str(db_file)]) == 0
    assert main(["audit", "anchor", "--db", str(db_file), "--out", str(anchor_file)]) == 0
    assert main(["audit", "anchor", "--db", str(db_file), "--verify", str(anchor_file)]) == 0


def test_interactive_workbench_ui_end_to_end_flow() -> None:
    server, runtime = create_workbench_server(host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"

    def post(path: str) -> dict[str, object]:
        req = urllib.request.Request(
            f"{base}{path}",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert "default-src 'none'" in resp.headers.get("Content-Security-Policy", "")
            return dict(json.loads(resp.read().decode("utf-8")))

    try:
        with urllib.request.urlopen(f"{base}/", timeout=3) as r:
            html = r.read().decode("utf-8")
            assert "PACTWIRE" in html

        s1 = post("/api/pair")
        assert s1["status"] == "PAIRED_E2E"
        s2 = post("/api/negotiate")
        assert s2["status"] == "PROPOSED_PACT"
        s3 = post("/api/attack/injection")
        assert s3["status"] == "FIREWALL_BLOCKED_INJECTION"
        s4 = post("/api/attack/tamper")
        assert s4["status"] == "MITM_TAMPER_REJECTED"
        s5 = post("/api/sign")
        assert s5["status"] == "RECEIPT_VERIFIED"
        assert "VERIFIED:" in str(s5["receipt_summary"])
        s6 = post("/api/reset")
        assert s6["status"] == "READY"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        runtime.close()
