"""End-to-end stdio MCP server tests verifying two MCP agents pairing and firewall guards."""

from __future__ import annotations

import io
import json
import threading
from pathlib import Path
from typing import Any

from pactwire.mcp_server import PactwireMCPServer
from pactwire.relay import create_blind_relay_server


def _call(srv: PactwireMCPServer, req_id: int, tool: str, args: dict[str, Any]) -> dict[str, Any]:
    resp = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": tool, "arguments": args},
        }
    )
    assert resp is not None
    return resp


def test_two_mcp_servers_pair_exchange_enforce_firewall_and_block_agent_signoff(
    tmp_path: Path,
) -> None:
    relay_srv, store = create_blind_relay_server(host="127.0.0.1", port=0)
    port = relay_srv.server_address[1]
    thread = threading.Thread(target=relay_srv.serve_forever, daemon=True)
    thread.start()
    relay_url = f"http://127.0.0.1:{port}"

    alice_mcp = PactwireMCPServer(relay_url=relay_url, state_dir=tmp_path / "alice")
    bob_mcp = PactwireMCPServer(relay_url=relay_url, state_dir=tmp_path / "bob")

    try:
        # Verify tools/list exposes 8 tools and NEVER exposes a human signing tool
        tools_resp = alice_mcp.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert tools_resp is not None
        tool_names = [t["name"] for t in tools_resp["result"]["tools"]]
        assert len(tool_names) == 8
        assert not any("human_sign" in name for name in tool_names)

        # Alice creates invite via MCP
        r_inv = _call(
            alice_mcp,
            2,
            "pact_create_invite",
            {
                "allowed_fields": ["budget_usd", "slot_utc", "notes"],
                "numeric_bounds": {"budget_usd": [0, 2000]},
                "canaries": ["PW_CANARY_MCP_TEST"],
            },
        )
        inv_data = json.loads(r_inv["result"]["content"][0]["text"])
        alice_handle = inv_data["session_handle"]
        invite_code = inv_data["invite_code"]

        # Bob joins via MCP
        r_join = _call(
            bob_mcp,
            3,
            "pact_join_invite",
            {
                "invite_code": invite_code,
                "allowed_fields": ["budget_usd", "slot_utc", "notes"],
                "wait_seconds": 2.0,
            },
        )
        join_data = json.loads(r_join["result"]["content"][0]["text"])
        bob_handle = join_data["session_handle"]

        # Alice completes handshake via MCP
        r_await = _call(
            alice_mcp, 4, "pact_await_peer", {"session_handle": alice_handle, "wait_seconds": 2.0}
        )
        await_data = json.loads(r_await["result"]["content"][0]["text"])
        assert await_data["sas_phrase"] == join_data["sas_phrase"]

        # Alice tries sending over-budget + canary over MCP -> FIREWALL_BLOCKED!
        r_blk = _call(
            alice_mcp,
            5,
            "pact_send",
            {
                "session_handle": alice_handle,
                "frame_type": "OFFER",
                "payload": {"budget_usd": 9999, "notes": "PW_CANARY_MCP_TEST"},
            },
        )
        assert r_blk["result"]["isError"] is True
        blk_body = json.loads(r_blk["result"]["content"][0]["text"])
        assert blk_body["pactwire"] == "FIREWALL_BLOCKED"

        # Agent trying to send raw SIGNOFF frame over MCP -> structurally forbidden!
        r_sig = _call(
            alice_mcp,
            6,
            "pact_send",
            {"session_handle": alice_handle, "frame_type": "SIGNOFF", "payload": {}},
        )
        assert r_sig["result"]["isError"] is True
        assert (
            json.loads(r_sig["result"]["content"][0]["text"])["pactwire"]
            == "HUMAN_SIGNOFF_FORBIDDEN_OVER_MCP"
        )

        # Clean proposal persisted for out-of-band human signoff
        r_prop = _call(
            alice_mcp,
            7,
            "pact_propose_agreement",
            {
                "session_handle": alice_handle,
                "terms": {"budget_usd": 1850, "slot_utc": "2026-12-30T15:00Z"},
            },
        )
        prop_data = json.loads(r_prop["result"]["content"][0]["text"])
        assert prop_data["status"] == "AWAITING_HUMAN_SIGNOFF"
        assert Path(prop_data["proposal_file"]).exists()

        # Bob polls and receives UNTRUSTED_REMOTE_PEER envelope
        r_poll = _call(bob_mcp, 8, "pact_poll", {"session_handle": bob_handle, "wait_seconds": 1.0})
        poll_data = json.loads(r_poll["result"]["content"][0]["text"])
        assert poll_data["count"] == 1
        assert poll_data["messages"][0]["trust_boundary"] == "UNTRUSTED_REMOTE_PEER"
        assert poll_data["messages"][0]["payload"]["terms"]["budget_usd"] == 1850

        # Smoke test serve_stdio framing loop
        out_buf = io.StringIO()
        init_line = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "initialize"}) + "\n"
        assert alice_mcp.serve_stdio(in_stream=io.StringIO(init_line), out_stream=out_buf) == 0
        init_resp = json.loads(out_buf.getvalue().strip())
        assert init_resp["result"]["serverInfo"]["name"] == "pactwire-mcp"

        # Relay saw zero plaintext
        assert b"1850" not in store.dump_raw_wire_bytes()
    finally:
        alice_mcp.close()
        bob_mcp.close()
        relay_srv.shutdown()
        relay_srv.server_close()
        thread.join(timeout=3)
