"""Plug-and-play JSON-RPC 2.0 stdio MCP server for Pactwire.

Enables personal AI agents (OpenClaw, Hermes Agent, Claude Code, Codex, Cursor)
to pair E2E-encrypted with another person's agent over a blind relay, negotiate
within a deterministic DisclosureContract, and propose agreements for out-of-band
human Ed25519 signoff.

Structural security invariant:
  This MCP server ONLY loads the node transport identity (`node.key`) and NEVER
  loads the human's signing key (`operator.key`) or exposes a signoff tool. Agents
  can negotiate and propose pacts, never unilaterally sign binding receipts.
"""

from __future__ import annotations

import json
import secrets
import sys
from pathlib import Path
from typing import Any, TextIO

from pactwire._version import __version__
from pactwire.crypto import CryptoProtocolError, IdentityKeypair
from pactwire.firewall import DisclosureContract
from pactwire.ledger import AuditLedger
from pactwire.pact import verify_receipt
from pactwire.relay import RelayClient, RelayError
from pactwire.session import FirewallBlockedError, PactSession

MAX_ACTIVE_SESSIONS = 64

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "pact_create_invite",
        "description": (
            "Create a high-entropy E2E pairing code (Magic-Wormhole style) bound to a "
            "deterministic local DisclosureContract so another person's agent can pair."
        ),
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "required": ["allowed_fields"],
            "properties": {
                "allowed_fields": {"type": "array", "items": {"type": "string"}},
                "numeric_bounds": {"type": "object"},
                "forbidden_terms": {"type": "array", "items": {"type": "string"}},
                "canaries": {"type": "array", "items": {"type": "string"}},
                "max_turns": {"type": "integer", "default": 12},
            },
        },
    },
    {
        "name": "pact_join_invite",
        "description": (
            "Join a peer's E2E invite code, complete the forward-secret X25519/Ed25519 "
            "handshake, and return the matching 4-word SAS fingerprint."
        ),
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "required": ["invite_code", "allowed_fields"],
            "properties": {
                "invite_code": {"type": "string"},
                "allowed_fields": {"type": "array", "items": {"type": "string"}},
                "numeric_bounds": {"type": "object"},
                "forbidden_terms": {"type": "array", "items": {"type": "string"}},
                "canaries": {"type": "array", "items": {"type": "string"}},
                "max_turns": {"type": "integer", "default": 12},
                "wait_seconds": {"type": "number", "default": 5.0},
            },
        },
    },
    {
        "name": "pact_await_peer",
        "description": "Wait for the invited peer to join and complete the E2E handshake.",
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "required": ["session_handle"],
            "properties": {
                "session_handle": {"type": "string"},
                "wait_seconds": {"type": "number", "default": 5.0},
            },
        },
    },
    {
        "name": "pact_send",
        "description": (
            "Send an E2E-encrypted structured frame (OFFER, COUNTER, QUERY, ANSWER, ABORT) "
            "after deterministic DisclosureFirewall inspection."
        ),
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "required": ["session_handle", "frame_type", "payload"],
            "properties": {
                "session_handle": {"type": "string"},
                "frame_type": {"type": "string"},
                "payload": {"type": "object"},
            },
        },
    },
    {
        "name": "pact_poll",
        "description": (
            "Poll and decrypt verified E2E messages from the peer, tagged explicitly as "
            "UNTRUSTED_REMOTE_PEER data."
        ),
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "required": ["session_handle"],
            "properties": {
                "session_handle": {"type": "string"},
                "wait_seconds": {"type": "number", "default": 0.5},
            },
        },
    },
    {
        "name": "pact_propose_agreement",
        "description": (
            "Propose canonical agreement terms for out-of-band bilateral human Ed25519 signoff. "
            "Agents cannot unilaterally sign agreements."
        ),
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "required": ["session_handle", "terms"],
            "properties": {
                "session_handle": {"type": "string"},
                "terms": {"type": "object"},
            },
        },
    },
    {
        "name": "pact_status",
        "description": "Inspect local session status, SAS fingerprint, and active pact proposal.",
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "required": ["session_handle"],
            "properties": {"session_handle": {"type": "string"}},
        },
    },
    {
        "name": "pact_verify_receipt",
        "description": "Verify a BilateralReceipt JSON offline using both humans' Ed25519 keys.",
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "required": ["receipt"],
            "properties": {"receipt": {"type": "object"}},
        },
    },
]


def _parse_contract(args: dict[str, Any]) -> DisclosureContract:
    raw_fields = args.get("allowed_fields")
    if not isinstance(raw_fields, list) or not raw_fields:
        raise ValueError("allowed_fields must be a non-empty list of strings.")
    allowed_fields = tuple(str(f).strip() for f in raw_fields if str(f).strip())
    if not allowed_fields:
        raise ValueError("allowed_fields must contain at least one non-empty field name.")

    bounds: dict[str, tuple[float | None, float | None]] = {}
    raw_bounds = args.get("numeric_bounds") or {}
    if not isinstance(raw_bounds, dict):
        raise ValueError("numeric_bounds must be an object mapping field -> [min, max].")
    for fname, pair in raw_bounds.items():
        if not isinstance(pair, (list, tuple)) or len(pair) != 2:
            raise ValueError(f"numeric_bounds['{fname}'] must be a 2-element [min, max] list.")
        lo = None if pair[0] is None else float(pair[0])
        hi = None if pair[1] is None else float(pair[1])
        bounds[str(fname)] = (lo, hi)

    forbidden = tuple(str(t) for t in (args.get("forbidden_terms") or []) if str(t))
    canaries = tuple(str(c) for c in (args.get("canaries") or []) if str(c))
    max_turns = int(args.get("max_turns", 12))
    return DisclosureContract(
        allowed_fields=allowed_fields,
        numeric_bounds=bounds,
        forbidden_terms=forbidden,
        canaries=canaries,
        max_turns=max_turns,
    )


class PactwireMCPServer:
    """Stateful stdio JSON-RPC 2.0 MCP server managing bounded Pactwire sessions."""

    def __init__(
        self,
        *,
        relay_url: str,
        state_dir: Path | None = None,
        identity: IdentityKeypair | None = None,
    ) -> None:
        self.relay_url = relay_url
        self.state_dir = state_dir
        if identity is not None:
            self.identity = identity
        elif state_dir is not None:
            self.identity = IdentityKeypair.load_or_create(state_dir / "node.key")
        else:
            self.identity = IdentityKeypair.generate()
        self.ledger = AuditLedger((state_dir / "audit.db") if state_dir is not None else ":memory:")
        self._sessions: dict[str, PactSession] = {}

    def close(self) -> None:
        self.ledger.close()

    def _register_session(self, session: PactSession) -> str:
        if len(self._sessions) >= MAX_ACTIVE_SESSIONS:
            oldest = next(iter(self._sessions))
            del self._sessions[oldest]
        handle = f"pw-{secrets.token_hex(6)}"
        self._sessions[handle] = session
        return handle

    def _get_session(self, handle: str) -> PactSession:
        sess = self._sessions.get(handle)
        if sess is None:
            raise KeyError(f"Unknown session_handle: {handle!r}")
        return sess

    def _persist_proposal(self, session_handle: str, session: PactSession) -> Path | None:
        if self.state_dir is None or session.active_proposal is None:
            return None
        p_dir = self.state_dir / "proposals"
        p_dir.mkdir(parents=True, exist_ok=True)
        path = p_dir / f"{session.active_proposal.pact_id}.json"
        record = {
            "session_handle": session_handle,
            "role": session.role,
            "sas_phrase": session.channel.sas_phrase if session.channel else None,
            "proposal": session.active_proposal.to_dict(),
        }
        path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        return path

    def _ok(self, req_id: Any, payload: dict[str, Any]) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}]
            },
        }

    def _err(self, req_id: Any, payload: dict[str, Any]) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "isError": True,
                "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
            },
        }

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 MCP message and return response (or None for notifications)."""
        method = msg.get("method")
        req_id = msg.get("id")
        if method == "notifications/initialized":
            return None
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "serverInfo": {"name": "pactwire-mcp", "version": __version__},
                    "capabilities": {"tools": {}},
                },
            }
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}
        if method != "tools/call":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }

        params = msg.get("params") or {}
        tool = str(params.get("name", ""))
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            return self._err(req_id, {"error": "Tool arguments must be an object."})

        try:
            if tool == "pact_create_invite":
                contract = _parse_contract(args)
                sess = PactSession(
                    role="initiator",
                    identity=self.identity,
                    contract=contract,
                    relay_client=RelayClient(self.relay_url),
                    ledger=self.ledger,
                )
                invite_code = sess.create_invite()
                handle = self._register_session(sess)
                return self._ok(
                    req_id,
                    {
                        "session_handle": handle,
                        "invite_code": invite_code,
                        "manifest_sha256": contract.manifest_sha256(),
                        "node_fingerprint": self.identity.fingerprint,
                    },
                )

            if tool == "pact_join_invite":
                contract = _parse_contract(args)
                sess = PactSession(
                    role="responder",
                    identity=self.identity,
                    contract=contract,
                    relay_client=RelayClient(self.relay_url),
                    ledger=self.ledger,
                )
                chan = sess.join_invite(
                    str(args["invite_code"]),
                    wait_seconds=float(args.get("wait_seconds", 5.0)),
                )
                handle = self._register_session(sess)
                return self._ok(
                    req_id,
                    {
                        "session_handle": handle,
                        "session_id": chan.session_id,
                        "sas_phrase": chan.sas_phrase,
                        "peer_fingerprint": chan.peer_fingerprint,
                    },
                )

            if tool == "pact_await_peer":
                sess = self._get_session(str(args["session_handle"]))
                chan = sess.await_peer(wait_seconds=float(args.get("wait_seconds", 5.0)))
                return self._ok(
                    req_id,
                    {
                        "session_id": chan.session_id,
                        "sas_phrase": chan.sas_phrase,
                        "peer_fingerprint": chan.peer_fingerprint,
                    },
                )

            if tool == "pact_send":
                sess = self._get_session(str(args["session_handle"]))
                frame_type = str(args["frame_type"]).upper()
                if frame_type == "SIGNOFF":
                    return self._err(
                        req_id,
                        {
                            "pactwire": "HUMAN_SIGNOFF_FORBIDDEN_OVER_MCP",
                            "reason": (
                                "Agents cannot send SIGNOFF over MCP. Human operators must sign "
                                "out-of-band using their separate operator Ed25519 key."
                            ),
                        },
                    )
                payload = args.get("payload")
                if not isinstance(payload, dict):
                    raise ValueError("payload must be a JSON object.")
                seq = sess.send(frame_type, payload)
                return self._ok(
                    req_id,
                    {"status": "SENT_E2E", "seq": seq, "turn_count": sess.turn_count},
                )

            if tool == "pact_poll":
                handle = str(args["session_handle"])
                sess = self._get_session(handle)
                messages = sess.poll(wait_seconds=float(args.get("wait_seconds", 0.5)))
                if sess.active_proposal is not None:
                    self._persist_proposal(handle, sess)
                return self._ok(req_id, {"count": len(messages), "messages": messages})

            if tool == "pact_propose_agreement":
                handle = str(args["session_handle"])
                sess = self._get_session(handle)
                terms = args.get("terms")
                if not isinstance(terms, dict):
                    raise ValueError("terms must be a JSON object.")
                proposal = sess.propose_pact(terms)
                saved_path = self._persist_proposal(handle, sess)
                return self._ok(
                    req_id,
                    {
                        "status": "AWAITING_HUMAN_SIGNOFF",
                        "pact_id": proposal.pact_id,
                        "pact_sha256": proposal.pact_sha256,
                        "proposal_file": str(saved_path) if saved_path else None,
                    },
                )

            if tool == "pact_status":
                sess = self._get_session(str(args["session_handle"]))
                return self._ok(
                    req_id,
                    {
                        "role": sess.role,
                        "paired": sess.is_paired,
                        "session_id": sess.channel.session_id if sess.channel else None,
                        "sas_phrase": sess.channel.sas_phrase if sess.channel else None,
                        "turn_count": sess.turn_count,
                        "active_proposal": (
                            sess.active_proposal.to_dict() if sess.active_proposal else None
                        ),
                        "has_local_signoff": sess.local_signoff is not None,
                        "has_peer_signoff": sess.peer_signoff is not None,
                    },
                )

            if tool == "pact_verify_receipt":
                receipt = args.get("receipt")
                if not isinstance(receipt, dict):
                    raise ValueError("receipt must be a JSON object.")
                valid, detail = verify_receipt(receipt)
                return self._ok(req_id, {"valid": valid, "detail": detail})

            return self._err(req_id, {"error": f"Unknown tool: {tool}"})
        except FirewallBlockedError as exc:
            return self._err(
                req_id,
                {"pactwire": "FIREWALL_BLOCKED", **exc.decision.to_dict()},
            )
        except (
            KeyError,
            ValueError,
            RuntimeError,
            TimeoutError,
            CryptoProtocolError,
            RelayError,
        ) as exc:
            return self._err(req_id, {"pactwire": "ERROR", "detail": str(exc)})

    def serve_stdio(
        self,
        *,
        in_stream: TextIO | None = None,
        out_stream: TextIO | None = None,
    ) -> int:
        reader = in_stream if in_stream is not None else sys.stdin
        writer = out_stream if out_stream is not None else sys.stdout
        for raw_line in reader:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                err = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error"},
                }
                writer.write(json.dumps(err) + "\n")
                writer.flush()
                continue
            if not isinstance(msg, dict):
                continue
            resp = self.handle_message(msg)
            if resp is not None:
                writer.write(json.dumps(resp, ensure_ascii=False) + "\n")
                writer.flush()
        return 0
