"""Tamper-evident SHA-256 hash-chained SQLite audit ledger with external WORM anchoring."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class LedgerEntry:
    """One immutable hash-chained event in the Pactwire audit ledger."""

    seq: int
    timestamp: str
    event_type: str
    session_id: str
    payload: dict[str, Any]
    prev_hash: str
    entry_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "session_id": self.session_id,
            "payload": self.payload,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }


def _compute_entry_hash(
    seq: int,
    timestamp: str,
    event_type: str,
    session_id: str,
    payload_json: str,
    prev_hash: str,
) -> str:
    raw = f"{seq}|{timestamp}|{event_type}|{session_id}|{payload_json}|{prev_hash}".encode()
    return hashlib.sha256(raw).hexdigest()


class AuditLedger:
    """Append-only SQLite SHA-256 hash-chained audit trail with checkpoint anchoring."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._lock = threading.Lock()
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False, timeout=5.0)
        if self._db_path != ":memory:":
            with contextlib.suppress(sqlite3.DatabaseError):
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_entries (
                seq INTEGER PRIMARY KEY,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                session_id TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            )
            """
        )
        self._conn.commit()
        if self._db_path != ":memory:":
            with contextlib.suppress(OSError):
                os.chmod(self._db_path, 0o600)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def append(
        self,
        event_type: str,
        payload: dict[str, Any],
        *,
        session_id: str = "local",
    ) -> LedgerEntry:
        payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        timestamp = datetime.now(timezone.utc).isoformat()
        with self._lock:
            row = self._conn.execute(
                "SELECT seq, entry_hash FROM audit_entries ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            next_seq = 1 if row is None else int(row[0]) + 1
            prev_hash = GENESIS_HASH if row is None else str(row[1])
            entry_hash = _compute_entry_hash(
                seq=next_seq,
                timestamp=timestamp,
                event_type=event_type,
                session_id=session_id,
                payload_json=payload_json,
                prev_hash=prev_hash,
            )
            self._conn.execute(
                """
                INSERT INTO audit_entries
                    (seq, timestamp, event_type, session_id, payload_json, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (next_seq, timestamp, event_type, session_id, payload_json, prev_hash, entry_hash),
            )
            self._conn.commit()
        return LedgerEntry(
            seq=next_seq,
            timestamp=timestamp,
            event_type=event_type,
            session_id=session_id,
            payload=json.loads(payload_json),
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

    def verify_chain(self) -> tuple[bool, int, str]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT seq, timestamp, event_type, session_id, payload_json, prev_hash, entry_hash
                FROM audit_entries
                ORDER BY seq ASC
                """
            ).fetchall()
        expected_prev = GENESIS_HASH
        for idx, row in enumerate(rows, start=1):
            seq, ts, ev_type, sess, pjson, prev_hash, stored_hash = row
            if int(seq) != idx:
                return (False, idx - 1, f"Sequence gap at position {idx} (got {seq}).")
            if str(prev_hash) != expected_prev:
                return (False, idx - 1, f"Broken hash chain at seq={seq}.")
            recomputed = _compute_entry_hash(
                seq=int(seq),
                timestamp=str(ts),
                event_type=str(ev_type),
                session_id=str(sess),
                payload_json=str(pjson),
                prev_hash=str(prev_hash),
            )
            if recomputed != str(stored_hash):
                return (False, idx - 1, f"Tampered payload detected at seq={seq}.")
            expected_prev = str(stored_hash)
        return (True, len(rows), f"Verified {len(rows)} hash-chained entries cleanly.")

    def export_anchor(self) -> dict[str, Any]:
        valid, total, detail = self.verify_chain()
        if not valid:
            raise ValueError(f"Cannot anchor tampered ledger: {detail}")
        with self._lock:
            row = self._conn.execute(
                "SELECT seq, entry_hash FROM audit_entries ORDER BY seq DESC LIMIT 1"
            ).fetchone()
        tip_seq = int(row[0]) if row is not None else 0
        tip_hash = str(row[1]) if row is not None else GENESIS_HASH
        exported_at = datetime.now(timezone.utc).isoformat()
        core = {
            "schema_version": 1,
            "entry_count": total,
            "tip_seq": tip_seq,
            "tip_hash": tip_hash,
            "exported_at": exported_at,
        }
        canonical = json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return {**core, "manifest_sha256": hashlib.sha256(canonical.encode("utf-8")).hexdigest()}

    def verify_anchor(self, anchor: dict[str, Any]) -> tuple[bool, str]:
        req = ("schema_version", "entry_count", "tip_seq", "tip_hash", "exported_at")
        if any(k not in anchor for k in req) or "manifest_sha256" not in anchor:
            return (False, "Malformed anchor manifest.")
        core = {k: anchor[k] for k in req}
        canonical = json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        expected_man = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if str(anchor["manifest_sha256"]) != expected_man:
            return (False, "Anchor manifest_sha256 mismatch.")
        valid, total, detail = self.verify_chain()
        if not valid:
            return (False, f"Ledger chain invalid: {detail}")
        tip_seq = int(anchor["tip_seq"])
        tip_hash = str(anchor["tip_hash"])
        if tip_seq == 0:
            return (tip_hash == GENESIS_HASH, f"Genesis anchor check (entries={total}).")
        if total < tip_seq:
            return (False, f"Ledger truncation/rollback detected: expected seq>={tip_seq}.")
        with self._lock:
            row = self._conn.execute(
                "SELECT entry_hash FROM audit_entries WHERE seq = ?",
                (tip_seq,),
            ).fetchone()
        if row is None or str(row[0]) != tip_hash:
            return (False, f"Ledger replacement/fork detected at seq={tip_seq}.")
        return (True, f"Anchor verified at seq={tip_seq} ({tip_hash[:12]}); total={total}.")
