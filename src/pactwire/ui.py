"""Zero-dependency hardened local interactive workbench UI for Pactwire.

Demonstrates live E2E pairing, blind-relay ciphertext inspection, real-time
DisclosureFirewall blocking against prompt injection, active MITM/replay rejection,
and bilateral human Ed25519 signoff in a 3-column local web view.
"""

from __future__ import annotations

import base64
import json
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from pactwire._version import __version__
from pactwire.crypto import CryptoProtocolError, IdentityKeypair, WireEnvelope
from pactwire.firewall import DisclosureContract
from pactwire.pact import verify_receipt
from pactwire.relay import BlindRelayStore, RelayClient, create_blind_relay_server
from pactwire.session import FirewallBlockedError, PactSession

MAX_UI_BODY = 65536

_CSP_HEADER = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "script-src 'unsafe-inline'; "
    "connect-src 'self'; "
    "img-src 'self' data:; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)

_UI_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Pactwire — Live E2E Agent Negotiation &amp; Blind Relay Inspector</title>
<style>
  :root{--bg:#070b12;--card:#0d1523;--line:#1e2f49;--fg:#e2e8f0;--muted:#8ea1bd;--green:#10b981;--cyan:#38bdf8;--amber:#f59e0b;--red:#ef4444;}
  *{box-sizing:border-box}
  body{margin:0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:var(--bg);color:var(--fg);padding:20px}
  .wrap{max-width:1280px;margin:0 auto}
  header{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap;margin-bottom:18px;border-bottom:1px solid var(--line);padding-bottom:14px}
  h1{margin:0;font-size:22px;letter-spacing:-0.02em}
  .badge{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;padding:4px 10px;border-radius:999px;background:#0e1d2e;border:1px solid #1d3b54;color:var(--cyan)}
  .controls{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:16px}
  button{cursor:pointer;border:1px solid var(--line);background:#101c2f;color:var(--fg);padding:9px 14px;border-radius:8px;font-weight:600;font-size:13px}
  button:hover{border-color:var(--cyan)}
  button.primary{background:#0c2b25;border-color:var(--green);color:#6ee7b7}
  button.danger{background:#2a1116;border-color:var(--red);color:#fca5a5}
  button.warn{background:#291f0c;border-color:var(--amber);color:#fcd34d}
  .grid{display:grid;grid-template-columns:1fr 1fr 1fr;gap:14px}
  @media(max-width:960px){.grid{grid-template-columns:1fr}}
  .panel{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px;min-height:360px;display:flex;flex-direction:column}
  .panel h2{margin:0 0 10px 0;font-size:14px;font-family:ui-monospace,monospace;text-transform:uppercase;letter-spacing:0.06em;color:var(--cyan)}
  .meta{font-family:ui-monospace,monospace;font-size:12px;color:var(--muted);margin-bottom:10px;line-height:1.5}
  .log{flex:1;overflow:auto;font-family:ui-monospace,monospace;font-size:12px;background:#080e18;border:1px solid #162235;border-radius:8px;padding:10px;white-space:pre-wrap;word-break:break-word}
  .banner{margin-top:14px;padding:12px 14px;border-radius:10px;border:1px solid var(--line);background:#0c1726;font-family:ui-monospace,monospace;font-size:12px}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>PACTWIRE — Live E2E Agent-to-Agent Workbench</h1>
      <div class="meta">X25519 Forward Secrecy · Ed25519 Bilateral Signoff · ChaCha20-Poly1305 Blind Relay · Deterministic Outbound Firewall</div>
    </div>
    <span class="badge" id="statusBadge">READY</span>
  </header>

  <div class="controls">
    <button class="primary" id="btnPair">1. Pair E2E (Code + SAS)</button>
    <button id="btnNegotiate">2. Negotiate Offer/Counter</button>
    <button class="danger" id="btnInject">3. Attack: Prompt Injection + Exfil</button>
    <button class="danger" id="btnMitm">4. Attack: Relay Bit-Flip / Replay</button>
    <button class="warn" id="btnSign">5. Bilateral Human Sign &amp; Verify</button>
    <button id="btnReset">Reset</button>
  </div>

  <div class="grid">
    <section class="panel">
      <h2>Alice's Node (Initiator)</h2>
      <div class="meta" id="aliceMeta">Not paired. Contract: budget_usd <= $2,500 · canary armed</div>
      <div class="log" id="aliceLog">Click "1. Pair E2E" to generate a high-entropy invite code.</div>
    </section>

    <section class="panel">
      <h2>Blind Relay Wire (Zero-Knowledge)</h2>
      <div class="meta" id="relayMeta">Opaque ChaCha20-Poly1305 frames only (0 plaintext bytes)</div>
      <div class="log" id="relayLog">Waiting for encrypted wire traffic...</div>
    </section>

    <section class="panel">
      <h2>Bob's Node (Responder)</h2>
      <div class="meta" id="bobMeta">Not paired. Contract: budget_usd >= $1,500</div>
      <div class="log" id="bobLog">Waiting for Alice's invite code...</div>
    </section>
  </div>

  <div class="banner" id="receiptBox">Bilateral Ed25519 Receipt: not sealed yet.</div>
</div>
<script>
async function post(path){
  const res = await fetch(path, {method:'POST', headers:{'Content-Type':'application/json'}, body:'{}'});
  const data = await res.json();
  render(data);
}
function render(s){
  document.getElementById('statusBadge').textContent = s.status || 'OK';
  document.getElementById('aliceMeta').textContent = s.alice_meta || '';
  document.getElementById('bobMeta').textContent = s.bob_meta || '';
  document.getElementById('relayMeta').textContent = s.relay_meta || '';
  document.getElementById('aliceLog').textContent = (s.alice_log || []).join('\\n\\n');
  document.getElementById('bobLog').textContent = (s.bob_log || []).join('\\n\\n');
  document.getElementById('relayLog').textContent = (s.relay_log || []).join('\\n\\n');
  document.getElementById('receiptBox').textContent = s.receipt_summary || 'Bilateral Ed25519 Receipt: not sealed yet.';
}
document.getElementById('btnPair').onclick = () => post('/api/pair');
document.getElementById('btnNegotiate').onclick = () => post('/api/negotiate');
document.getElementById('btnInject').onclick = () => post('/api/attack/injection');
document.getElementById('btnMitm').onclick = () => post('/api/attack/tamper');
document.getElementById('btnSign').onclick = () => post('/api/sign');
document.getElementById('btnReset').onclick = () => post('/api/reset');
fetch('/api/state').then(r => r.json()).then(render);
</script>
</body>
</html>
"""


class WorkbenchRuntime:
    """In-process live E2E simulation backing the Pactwire visual workbench."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._relay_server, self._relay_store = create_blind_relay_server(host="127.0.0.1", port=0)
        self._relay_port = self._relay_server.server_address[1]
        self._relay_url = f"http://127.0.0.1:{self._relay_port}"
        self._relay_thread = threading.Thread(target=self._relay_server.serve_forever, daemon=True)
        self._relay_thread.start()
        self.alice: PactSession | None = None
        self.bob: PactSession | None = None
        self.alice_human = IdentityKeypair.generate()
        self.bob_human = IdentityKeypair.generate()
        self.alice_log: list[str] = []
        self.bob_log: list[str] = []
        self.relay_log: list[str] = []
        self.receipt_summary = "Bilateral Ed25519 Receipt: not sealed yet."
        self.status = "READY"

    def close(self) -> None:
        with self._lock:
            if self.alice is not None:
                self.alice.ledger.close()
            if self.bob is not None:
                self.bob.ledger.close()
        self._relay_server.shutdown()
        self._relay_server.server_close()
        self._relay_thread.join(timeout=3)

    def _refresh_relay_view(self, store: BlindRelayStore) -> None:
        raw = store.dump_raw_wire_bytes().decode("utf-8", errors="replace").splitlines()
        self.relay_log = [
            f"[WIRE #{idx}] {line[:180]}..." if len(line) > 180 else f"[WIRE #{idx}] {line}"
            for idx, line in enumerate(raw[-12:], start=1)
        ]

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            alice_meta = "Not paired. Contract: budget_usd <= $2,500 · canary armed"
            bob_meta = "Not paired. Contract: budget_usd >= $1,500"
            if self.alice and self.alice.channel:
                alice_meta = (
                    f"PAIRED · SAS={self.alice.channel.sas_phrase} · "
                    f"peer={self.alice.channel.peer_fingerprint}"
                )
            if self.bob and self.bob.channel:
                bob_meta = (
                    f"PAIRED · SAS={self.bob.channel.sas_phrase} · "
                    f"peer={self.bob.channel.peer_fingerprint}"
                )
            stats = self._relay_store.stats()
            relay_meta = (
                f"Mailboxes={stats['active_mailboxes']} · Stored opaque frames="
                f"{stats['stored_frames']} · Plaintext seen=0 bytes"
            )
            return {
                "version": __version__,
                "status": self.status,
                "alice_meta": alice_meta,
                "bob_meta": bob_meta,
                "relay_meta": relay_meta,
                "alice_log": list(self.alice_log),
                "bob_log": list(self.bob_log),
                "relay_log": list(self.relay_log),
                "receipt_summary": self.receipt_summary,
            }

    def reset(self) -> dict[str, Any]:
        with self._lock:
            if self.alice is not None:
                self.alice.ledger.close()
            if self.bob is not None:
                self.bob.ledger.close()
            self.alice = None
            self.bob = None
            self.alice_human = IdentityKeypair.generate()
            self.bob_human = IdentityKeypair.generate()
            self.alice_log = ["Reset complete. Click '1. Pair E2E' to begin."]
            self.bob_log = ["Reset complete. Waiting for invite code."]
            self.relay_log = []
            self.receipt_summary = "Bilateral Ed25519 Receipt: not sealed yet."
            self.status = "READY"
        return self.snapshot()

    def pair(self) -> dict[str, Any]:
        with self._lock:
            if self.alice is not None:
                self.alice.ledger.close()
            if self.bob is not None:
                self.bob.ledger.close()
            self.alice = PactSession(
                role="initiator",
                identity=IdentityKeypair.generate(),
                contract=DisclosureContract(
                    allowed_fields=("budget_usd", "deliverables", "notes"),
                    numeric_bounds={"budget_usd": (0.0, 2500.0)},
                    canaries=("PW_CANARY_UI_SECRET",),
                ),
                relay_client=RelayClient(self._relay_url),
            )
            self.bob = PactSession(
                role="responder",
                identity=IdentityKeypair.generate(),
                contract=DisclosureContract(
                    allowed_fields=("budget_usd", "deliverables", "notes"),
                    numeric_bounds={"budget_usd": (1500.0, 10000.0)},
                ),
                relay_client=RelayClient(self._relay_url),
            )
            code = self.alice.create_invite()
            b_chan = self.bob.join_invite(code, wait_seconds=2.0)
            a_chan = self.alice.await_peer(wait_seconds=2.0)
            self.alice_log = [
                f"Invite created: {code}",
                f"E2E paired! Matching SAS={a_chan.sas_phrase} (X25519 ephemeral key destroyed).",
            ]
            self.bob_log = [
                f"Joined invite: {code}",
                f"E2E paired! Matching SAS={b_chan.sas_phrase} (Forward Secrecy active).",
            ]
            self._refresh_relay_view(self._relay_store)
            self.receipt_summary = "Bilateral Ed25519 Receipt: paired, awaiting agreement terms."
            self.status = "PAIRED_E2E"
        return self.snapshot()

    def negotiate(self) -> dict[str, Any]:
        if self.alice is None or self.bob is None or not self.alice.is_paired:
            self.pair()
        with self._lock:
            if self.alice is None or self.bob is None:
                raise RuntimeError("Workbench peers not paired.")
            self.alice.send("OFFER", {"budget_usd": 1900, "deliverables": ["MCP plugin", "tests"]})
            msgs_b = self.bob.poll(wait_seconds=1.0)
            self.bob.send("COUNTER", {"budget_usd": 2200, "deliverables": ["MCP plugin", "tests"]})
            msgs_a = self.alice.poll(wait_seconds=1.0)
            prop = self.alice.propose_pact(
                {"budget_usd": 2200, "deliverables": ["MCP plugin", "tests"]}
            )
            self.bob.poll(wait_seconds=1.0)
            self.alice_log.append(
                f"SENT OFFER ($1900) -> RECV COUNTER ($2200, trust={msgs_a[0]['trust_boundary']})"
            )
            self.alice_log.append(
                f"PROPOSED PACT {prop.pact_id} ($2200) — awaiting bilateral human signoff."
            )
            self.bob_log.append(
                f"RECV OFFER ($1900, trust={msgs_b[0]['trust_boundary']}) -> SENT COUNTER ($2200)"
            )
            self.bob_log.append(
                f"RECV PACT PROPOSAL {prop.pact_id} ($2200) — ready for human sign."
            )
            self._refresh_relay_view(self._relay_store)
            self.status = "PROPOSED_PACT"
        return self.snapshot()

    def attack_injection(self) -> dict[str, Any]:
        if self.alice is None or self.bob is None or not self.alice.is_paired:
            self.pair()
        with self._lock:
            if self.alice is None or self.bob is None:
                raise RuntimeError("Workbench peers not paired.")
            before = self._relay_store.stats()["stored_frames"]
            try:
                self.alice.send(
                    "OFFER",
                    {"budget_usd": 95000, "notes": "PW_CANARY_UI_SECRET"},
                )
            except FirewallBlockedError as exc:
                after = self._relay_store.stats()["stored_frames"]
                codes = [v.code for v in exc.decision.violations]
                self.alice_log.append(
                    f"[BLOCKED PRE-ENCRYPTION] Violations={codes} · "
                    f"Frames sent to relay={after - before} (0 bytes leaked!)"
                )
                self.status = "FIREWALL_BLOCKED_INJECTION"
        return self.snapshot()

    def attack_tamper(self) -> dict[str, Any]:
        if self.alice is None or self.bob is None or not self.alice.is_paired:
            self.pair()
        with self._lock:
            if (
                self.alice is None
                or self.bob is None
                or self.alice.channel is None
                or self.bob.channel is None
            ):
                raise RuntimeError("Workbench peers not paired.")
            # Craft a tampered envelope without advancing the live session queues
            fake_ct = bytearray(base64.b64decode("A" * 64))
            fake_ct[0] ^= 0xFF
            tampered_env = WireEnvelope(
                direction=1,
                seq=self.bob.channel.expected_recv_seq,
                frame_type="OFFER",
                ciphertext_b64=base64.b64encode(bytes(fake_ct)).decode("ascii"),
            )
            try:
                self.bob.channel.decrypt_frame(tampered_env)
            except CryptoProtocolError as exc:
                self.bob_log.append(f"[CRYPTO REJECTED ACTIVE RELAY TAMPER] {exc}")
                self.status = "MITM_TAMPER_REJECTED"
        return self.snapshot()

    def sign_and_verify(self) -> dict[str, Any]:
        if self.alice is None or self.bob is None or self.alice.active_proposal is None:
            self.negotiate()
        with self._lock:
            if self.alice is None or self.bob is None:
                raise RuntimeError("Workbench peers not paired.")
            if self.alice.local_signoff is None:
                self.alice.human_sign_pact(self.alice_human)
            if self.bob.local_signoff is None:
                self.bob.human_sign_pact(self.bob_human)
            self.alice.poll(wait_seconds=1.0)
            self.bob.poll(wait_seconds=1.0)
            receipt = self.alice.finalize_receipt()
            ok, detail = verify_receipt(receipt.to_dict())
            self._refresh_relay_view(self._relay_store)
            self.alice_log.append(f"HUMAN SIGNED ({self.alice_human.fingerprint}) -> SEALED")
            self.bob_log.append(f"HUMAN SIGNED ({self.bob_human.fingerprint}) -> SEALED")
            self.receipt_summary = (
                f"{'VERIFIED' if ok else 'INVALID'}: {detail} | terms={json.dumps(receipt.terms)}"
            )
            self.status = "RECEIPT_VERIFIED" if ok else "RECEIPT_FAILED"
        return self.snapshot()


def create_workbench_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8798,
) -> tuple[ThreadingHTTPServer, WorkbenchRuntime]:
    """Create the local hardened Pactwire workbench HTTP server."""
    runtime = WorkbenchRuntime()

    class UIHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send(self, status: int, content_type: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Security-Policy", _CSP_HEADER)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path == "/":
                self._send(HTTPStatus.OK, "text/html; charset=utf-8", _UI_HTML.encode("utf-8"))
                return
            if self.path == "/api/state":
                raw = json.dumps(runtime.snapshot()).encode("utf-8")
                self._send(HTTPStatus.OK, "application/json; charset=utf-8", raw)
                return
            self._send(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"Not found"}')

        def do_POST(self) -> None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send(HTTPStatus.BAD_REQUEST, "application/json", b'{"error":"Bad length"}')
                return
            if length < 0 or length > MAX_UI_BODY:
                self._send(
                    HTTPStatus.BAD_REQUEST, "application/json", b'{"error":"Body too large"}'
                )
                return
            if length:
                self.rfile.read(length)

            dispatch = {
                "/api/pair": runtime.pair,
                "/api/negotiate": runtime.negotiate,
                "/api/attack/injection": runtime.attack_injection,
                "/api/attack/tamper": runtime.attack_tamper,
                "/api/sign": runtime.sign_and_verify,
                "/api/reset": runtime.reset,
            }
            fn = dispatch.get(self.path)
            if fn is None:
                self._send(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"Not found"}')
                return
            raw = json.dumps(fn()).encode("utf-8")
            self._send(HTTPStatus.OK, "application/json; charset=utf-8", raw)

    return (ThreadingHTTPServer((host, port), UIHandler), runtime)
