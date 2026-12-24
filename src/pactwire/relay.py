"""Zero-knowledge blind mailbox relay server and HTTP client for Pactwire.

The blind relay routes strictly opaque ChaCha20-Poly1305 handshake bundles and
transport frames behind NATs without ever seeing invite codes, identities,
disclosure policies, or plaintext negotiation terms.

Hardening controls:
  - Write-once handshake slots per mailbox (blocks 3rd-party room hijacking)
  - Bounded mailbox count, bounded frames per mailbox, and TTL expiration
  - Strict 192 KiB body cap + per-IP sliding-window rate limiter
  - Stdlib http.client client (fail-closed http/https scheme validation)
"""

from __future__ import annotations

import http.client
import json
import re
import threading
import time
import urllib.parse
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from pactwire.crypto import (
    DIR_INIT_TO_RESP,
    DIR_RESP_TO_INIT,
    HandshakeBundle,
    WireEnvelope,
)

MAX_RELAY_BODY = 196608  # 192 KiB
DEFAULT_MAX_MAILBOXES = 512
DEFAULT_MAX_FRAMES_PER_MAILBOX = 128
DEFAULT_MAILBOX_TTL_SECONDS = 3600.0
DEFAULT_RATE_LIMIT_PER_MINUTE = 600

_MAILBOX_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_VALID_ROLES = frozenset({"initiator", "responder"})


class RelayError(RuntimeError):
    """Fail-closed blind relay transport error."""


def validate_relay_url(url: str) -> urllib.parse.ParseResult:
    """Validate that a relay base URL uses http:// or https:// (fail-closed)."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"Relay URL must use http:// or https://, got: {url!r}")
    return parsed


class _RateLimiter:
    def __init__(self, max_per_minute: int = DEFAULT_RATE_LIMIT_PER_MINUTE) -> None:
        self._max = max(1, max_per_minute)
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, ip: str) -> bool:
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            bucket = self._hits.get(ip)
            if bucket is None:
                if len(self._hits) >= 2048:
                    self._hits.clear()
                bucket = deque()
                self._hits[ip] = bucket
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self._max:
                return False
            bucket.append(now)
            return True


@dataclass
class _MailboxRoom:
    mailbox_id: str
    created_at: float = field(default_factory=time.monotonic)
    handshakes: dict[str, dict[str, str]] = field(default_factory=dict)
    frames: dict[int, list[dict[str, Any]]] = field(
        default_factory=lambda: {DIR_INIT_TO_RESP: [], DIR_RESP_TO_INIT: []}
    )


class BlindRelayStore:
    """Thread-safe bounded in-memory store holding ONLY opaque ciphertext blobs."""

    def __init__(
        self,
        *,
        max_mailboxes: int = DEFAULT_MAX_MAILBOXES,
        max_frames_per_mailbox: int = DEFAULT_MAX_FRAMES_PER_MAILBOX,
        ttl_seconds: float = DEFAULT_MAILBOX_TTL_SECONDS,
    ) -> None:
        self._max_mailboxes = max(1, max_mailboxes)
        self._max_frames = max(1, max_frames_per_mailbox)
        self._ttl_seconds = max(1.0, ttl_seconds)
        self._rooms: OrderedDict[str, _MailboxRoom] = OrderedDict()
        self._raw_wire_log: list[bytes] = []
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)

    def _evict_expired_locked(self) -> None:
        cutoff = time.monotonic() - self._ttl_seconds
        expired = [mid for mid, room in self._rooms.items() if room.created_at < cutoff]
        for mid in expired:
            del self._rooms[mid]

    def _get_or_create_locked(self, mailbox_id: str) -> _MailboxRoom:
        if not _MAILBOX_ID_RE.match(mailbox_id):
            raise ValueError("Invalid mailbox_id format (expected 32 lowercase hex chars).")
        self._evict_expired_locked()
        room = self._rooms.get(mailbox_id)
        if room is not None:
            self._rooms.move_to_end(mailbox_id)
            return room
        while len(self._rooms) >= self._max_mailboxes:
            self._rooms.popitem(last=False)
        room = _MailboxRoom(mailbox_id=mailbox_id)
        self._rooms[mailbox_id] = room
        return room

    def put_handshake(self, mailbox_id: str, bundle: HandshakeBundle, raw_body: bytes) -> None:
        if bundle.mailbox_id != mailbox_id:
            raise ValueError("Bundle mailbox_id does not match URL path.")
        with self._cond:
            room = self._get_or_create_locked(mailbox_id)
            if bundle.role in room.handshakes:
                raise FileExistsError(
                    f"Handshake slot '{bundle.role}' already occupied for mailbox."
                )
            room.handshakes[bundle.role] = bundle.to_dict()
            self._raw_wire_log.append(raw_body)
            self._cond.notify_all()

    def get_handshake(
        self,
        mailbox_id: str,
        role: str,
        *,
        wait_seconds: float = 0.0,
    ) -> dict[str, str] | None:
        if not _MAILBOX_ID_RE.match(mailbox_id) or role not in _VALID_ROLES:
            raise ValueError("Invalid mailbox_id or role.")
        deadline = time.monotonic() + max(0.0, min(wait_seconds, 30.0))
        with self._cond:
            while True:
                self._evict_expired_locked()
                room = self._rooms.get(mailbox_id)
                if room is not None and role in room.handshakes:
                    return dict(room.handshakes[role])
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                self._cond.wait(timeout=min(remaining, 0.25))

    def put_frame(self, mailbox_id: str, envelope: WireEnvelope, raw_body: bytes) -> None:
        with self._cond:
            room = self._get_or_create_locked(mailbox_id)
            queue = room.frames[envelope.direction]
            if len(queue) >= self._max_frames:
                raise OverflowError("Mailbox frame capacity reached.")
            queue.append(envelope.to_dict())
            self._raw_wire_log.append(raw_body)
            self._cond.notify_all()

    def poll_frames(
        self,
        mailbox_id: str,
        direction: int,
        *,
        after_seq: int = 0,
        wait_seconds: float = 0.0,
    ) -> list[dict[str, Any]]:
        if not _MAILBOX_ID_RE.match(mailbox_id) or direction not in {
            DIR_INIT_TO_RESP,
            DIR_RESP_TO_INIT,
        }:
            raise ValueError("Invalid mailbox_id or direction.")
        deadline = time.monotonic() + max(0.0, min(wait_seconds, 30.0))
        with self._cond:
            while True:
                self._evict_expired_locked()
                room = self._rooms.get(mailbox_id)
                if room is not None:
                    matched = [dict(f) for f in room.frames[direction] if int(f["seq"]) > after_seq]
                    if matched:
                        return matched
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return []
                self._cond.wait(timeout=min(remaining, 0.25))

    def stats(self) -> dict[str, int]:
        with self._lock:
            self._evict_expired_locked()
            total_frames = sum(
                len(r.frames[DIR_INIT_TO_RESP]) + len(r.frames[DIR_RESP_TO_INIT])
                for r in self._rooms.values()
            )
            return {
                "active_mailboxes": len(self._rooms),
                "max_mailboxes": self._max_mailboxes,
                "stored_frames": total_frames,
            }

    def dump_raw_wire_bytes(self) -> bytes:
        """Return concatenated raw wire payloads stored by the relay for audits."""
        with self._lock:
            return b"\n".join(self._raw_wire_log)


def create_blind_relay_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8799,
    store: BlindRelayStore | None = None,
    rate_limit_per_minute: int = DEFAULT_RATE_LIMIT_PER_MINUTE,
) -> tuple[ThreadingHTTPServer, BlindRelayStore]:
    """Create a hardened zero-knowledge HTTP blind relay server."""
    relay_store = store if store is not None else BlindRelayStore()
    limiter = _RateLimiter(max_per_minute=rate_limit_per_minute)

    class BlindRelayHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, data: dict[str, Any]) -> None:
            raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _check_rate_limit(self) -> bool:
            ip = str(self.client_address[0]) if self.client_address else "unknown"
            if not limiter.allow(ip):
                self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "Rate limit exceeded."})
                return False
            return True

        def _read_body(self) -> tuple[bytes, dict[str, Any]] | None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length."})
                return None
            if length <= 0 or length > MAX_RELAY_BODY:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Body size out of bounds."})
                return None
            raw = self.rfile.read(length)
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Malformed JSON payload."})
                return None
            if not isinstance(parsed, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Payload must be JSON object."})
                return None
            return (raw, parsed)

        def do_GET(self) -> None:
            if not self._check_rate_limit():
                return
            parsed = urllib.parse.urlparse(self.path)
            parts = [p for p in parsed.path.split("/") if p]
            qs = urllib.parse.parse_qs(parsed.query)

            if parts == ["v1", "health"]:
                self._send_json(
                    HTTPStatus.OK,
                    {"status": "ok", "service": "pactwire-blind-relay", **relay_store.stats()},
                )
                return

            if len(parts) == 5 and parts[0] == "v1" and parts[1] == "m" and parts[3] == "handshake":
                mailbox_id, role = parts[2], parts[4]
                wait = float(qs.get("wait", ["0"])[0] or "0")
                try:
                    bundle = relay_store.get_handshake(mailbox_id, role, wait_seconds=wait)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                if bundle is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"status": "waiting"})
                    return
                self._send_json(HTTPStatus.OK, {"bundle": bundle})
                return

            if len(parts) == 4 and parts[0] == "v1" and parts[1] == "m" and parts[3] == "frames":
                mailbox_id = parts[2]
                try:
                    direction = int(qs.get("direction", ["0"])[0])
                    after_seq = int(qs.get("after", ["0"])[0])
                    wait = float(qs.get("wait", ["0"])[0] or "0")
                    frames = relay_store.poll_frames(
                        mailbox_id, direction, after_seq=after_seq, wait_seconds=wait
                    )
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, {"frames": frames})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})

        def do_POST(self) -> None:
            if not self._check_rate_limit():
                return
            parsed = urllib.parse.urlparse(self.path)
            parts = [p for p in parsed.path.split("/") if p]
            body_pair = self._read_body()
            if body_pair is None:
                return
            raw, data = body_pair

            if len(parts) == 4 and parts[0] == "v1" and parts[1] == "m" and parts[3] == "handshake":
                mailbox_id = parts[2]
                try:
                    bundle = HandshakeBundle.from_dict(data)
                    relay_store.put_handshake(mailbox_id, bundle, raw)
                except FileExistsError as exc:
                    self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                    return
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.CREATED, {"status": "stored"})
                return

            if len(parts) == 4 and parts[0] == "v1" and parts[1] == "m" and parts[3] == "frames":
                mailbox_id = parts[2]
                try:
                    env = WireEnvelope.from_dict(data)
                    relay_store.put_frame(mailbox_id, env, raw)
                except OverflowError as exc:
                    self._send_json(HTTPStatus.INSUFFICIENT_STORAGE, {"error": str(exc)})
                    return
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.CREATED, {"status": "queued", "seq": env.seq})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})

    return (ThreadingHTTPServer((host, port), BlindRelayHandler), relay_store)


class RelayClient:
    """Stdlib HTTP/HTTPS client talking to a Pactwire zero-knowledge blind relay."""

    def __init__(self, base_url: str, *, timeout_seconds: float = 15.0) -> None:
        parsed = validate_relay_url(base_url)
        self._scheme = parsed.scheme
        self._host = str(parsed.hostname)
        self._port = parsed.port or (443 if self._scheme == "https" else 80)
        self._prefix = parsed.path.rstrip("/")
        self._timeout = timeout_seconds

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> tuple[int, dict[str, Any]]:
        full_path = f"{self._prefix}{path}"
        body = (
            json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
        )
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(body))
        effective_timeout = timeout if timeout is not None else self._timeout
        conn: http.client.HTTPConnection = (
            http.client.HTTPSConnection(self._host, self._port, timeout=effective_timeout)
            if self._scheme == "https"
            else http.client.HTTPConnection(self._host, self._port, timeout=effective_timeout)
        )
        try:
            conn.request(method, full_path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            status = int(resp.status)
            parsed = json.loads(raw) if raw.strip() else {}
            return (status, parsed if isinstance(parsed, dict) else {"data": parsed})
        except (OSError, http.client.HTTPException, TimeoutError, json.JSONDecodeError) as exc:
            raise RelayError(f"Blind relay request failed ({method} {path}): {exc}") from exc
        finally:
            conn.close()

    def health(self) -> dict[str, Any]:
        status, data = self._request("GET", "/v1/health")
        if status != 200:
            raise RelayError(f"Relay health failed: HTTP {status}")
        return data

    def post_handshake(self, mailbox_id: str, bundle: HandshakeBundle) -> None:
        status, data = self._request("POST", f"/v1/m/{mailbox_id}/handshake", bundle.to_dict())
        if status not in {200, 201}:
            raise RelayError(f"Relay rejected handshake (HTTP {status}): {data.get('error', data)}")

    def get_handshake(
        self,
        mailbox_id: str,
        peer_role: str,
        *,
        wait_seconds: float = 5.0,
    ) -> HandshakeBundle | None:
        status, data = self._request(
            "GET",
            f"/v1/m/{mailbox_id}/handshake/{peer_role}?wait={wait_seconds:.2f}",
            timeout=max(self._timeout, wait_seconds + 5.0),
        )
        if status == 404:
            return None
        if status != 200 or "bundle" not in data:
            raise RelayError(f"Relay handshake fetch failed (HTTP {status}): {data}")
        return HandshakeBundle.from_dict(data["bundle"])

    def post_frame(self, mailbox_id: str, envelope: WireEnvelope) -> None:
        status, data = self._request("POST", f"/v1/m/{mailbox_id}/frames", envelope.to_dict())
        if status not in {200, 201}:
            raise RelayError(f"Relay rejected frame (HTTP {status}): {data.get('error', data)}")

    def poll_frames(
        self,
        mailbox_id: str,
        direction: int,
        *,
        after_seq: int = 0,
        wait_seconds: float = 0.0,
    ) -> list[WireEnvelope]:
        status, data = self._request(
            "GET",
            f"/v1/m/{mailbox_id}/frames?direction={direction}&after={after_seq}&wait={wait_seconds:.2f}",
            timeout=max(self._timeout, wait_seconds + 5.0),
        )
        if status != 200:
            raise RelayError(f"Relay poll failed (HTTP {status}): {data}")
        raw_frames = data.get("frames", [])
        return [WireEnvelope.from_dict(item) for item in raw_frames]
