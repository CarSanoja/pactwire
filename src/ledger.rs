//! Tamper-evident SHA-256 hash-chained SQLite WAL audit ledger.

use crate::crypto::{canonical_json_bytes, sha256_hex};
use chrono::Utc;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use thiserror::Error;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Error)]
pub enum LedgerError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub seq: i64,
    pub ts_utc: String,
    pub session_id: String,
    pub event_type: String,
    pub payload: Value,
    pub prev_hash: String,
    pub event_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainVerification {
    pub valid: bool,
    pub event_count: usize,
    pub head_hash: String,
    pub failure_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerAnchor {
    pub schema_version: String,
    pub event_count: usize,
    pub head_hash: String,
    pub exported_at_utc: String,
}

fn compute_event_hash(
    ts_utc: &str,
    session_id: &str,
    event_type: &str,
    payload: &Value,
    prev_hash: &str,
) -> String {
    let material = json!({
        "ts_utc": ts_utc,
        "session_id": session_id,
        "event_type": event_type,
        "payload": payload,
        "prev_hash": prev_hash,
    });
    sha256_hex(&canonical_json_bytes(&material))
}

/// Append-only SHA-256 hash-chained SQLite WAL ledger for session events.
pub struct AuditLedger {
    conn: Connection,
}

impl AuditLedger {
    pub fn open(path: &Path) -> Result<Self, LedgerError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        Self::init_conn(conn)
    }

    pub fn in_memory() -> Result<Self, LedgerError> {
        let conn = Connection::open_in_memory()?;
        Self::init_conn(conn)
    }

    fn init_conn(conn: Connection) -> Result<Self, LedgerError> {
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA busy_timeout = 5000;
            CREATE TABLE IF NOT EXISTS events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                ts_utc TEXT NOT NULL,
                session_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL
            );
            ",
        )?;
        Ok(Self { conn })
    }

    fn latest_hash(&self) -> Result<String, LedgerError> {
        let mut stmt = self
            .conn
            .prepare("SELECT event_hash FROM events ORDER BY seq DESC LIMIT 1")?;
        let mut rows = stmt.query([])?;
        if let Some(row) = rows.next()? {
            Ok(row.get(0)?)
        } else {
            Ok(GENESIS_HASH.to_string())
        }
    }

    pub fn append(
        &self,
        session_id: &str,
        event_type: &str,
        payload: &Value,
    ) -> Result<LedgerEntry, LedgerError> {
        let ts_utc = Utc::now().to_rfc3339();
        let prev_hash = self.latest_hash()?;
        let event_hash = compute_event_hash(&ts_utc, session_id, event_type, payload, &prev_hash);
        let payload_json = String::from_utf8_lossy(&canonical_json_bytes(payload)).into_owned();

        self.conn.execute(
            "INSERT INTO events (ts_utc, session_id, event_type, payload_json, prev_hash, event_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![ts_utc, session_id, event_type, payload_json, prev_hash, event_hash],
        )?;
        let seq = self.conn.last_insert_rowid();
        Ok(LedgerEntry {
            seq,
            ts_utc,
            session_id: session_id.to_string(),
            event_type: event_type.to_string(),
            payload: payload.clone(),
            prev_hash,
            event_hash,
        })
    }

    pub fn list_events(&self, limit: usize) -> Result<Vec<LedgerEntry>, LedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, ts_utc, session_id, event_type, payload_json, prev_hash, event_hash
             FROM events ORDER BY seq ASC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            let payload_str: String = r.get(4)?;
            let payload: Value =
                serde_json::from_str(&payload_str).unwrap_or(Value::String(payload_str));
            Ok(LedgerEntry {
                seq: r.get(0)?,
                ts_utc: r.get(1)?,
                session_id: r.get(2)?,
                event_type: r.get(3)?,
                payload,
                prev_hash: r.get(5)?,
                event_hash: r.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn verify_chain(&self) -> Result<ChainVerification, LedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, ts_utc, session_id, event_type, payload_json, prev_hash, event_hash
             FROM events ORDER BY seq ASC",
        )?;
        let mut rows = stmt.query([])?;
        let mut expected_prev = GENESIS_HASH.to_string();
        let mut count = 0usize;

        while let Some(row) = rows.next()? {
            let seq: i64 = row.get(0)?;
            let ts_utc: String = row.get(1)?;
            let session_id: String = row.get(2)?;
            let event_type: String = row.get(3)?;
            let payload_json: String = row.get(4)?;
            let prev_hash: String = row.get(5)?;
            let stored_hash: String = row.get(6)?;

            if prev_hash != expected_prev {
                let reason = format!(
                    "broken prev_hash link at seq={seq}: expected {expected_prev}, got {prev_hash}"
                );
                return Ok(ChainVerification {
                    valid: false,
                    event_count: count,
                    head_hash: expected_prev,
                    failure_reason: Some(reason),
                });
            }
            let payload: Value = match serde_json::from_str(&payload_json) {
                Ok(v) => v,
                Err(e) => {
                    return Ok(ChainVerification {
                        valid: false,
                        event_count: count,
                        head_hash: expected_prev,
                        failure_reason: Some(format!("corrupt JSON at seq={seq}: {e}")),
                    });
                }
            };
            let recomputed =
                compute_event_hash(&ts_utc, &session_id, &event_type, &payload, &prev_hash);
            if recomputed != stored_hash {
                return Ok(ChainVerification {
                    valid: false,
                    event_count: count,
                    head_hash: expected_prev,
                    failure_reason: Some(format!(
                        "event_hash tamper detected at seq={seq}: expected {recomputed}, stored {stored_hash}"
                    )),
                });
            }
            expected_prev = stored_hash;
            count += 1;
        }

        Ok(ChainVerification {
            valid: true,
            event_count: count,
            head_hash: expected_prev,
            failure_reason: None,
        })
    }

    pub fn export_anchor(&self) -> Result<LedgerAnchor, LedgerError> {
        let check = self.verify_chain()?;
        Ok(LedgerAnchor {
            schema_version: "pactwire-anchor-v2".to_string(),
            event_count: check.event_count,
            head_hash: check.head_hash,
            exported_at_utc: Utc::now().to_rfc3339(),
        })
    }

    pub fn verify_anchor(&self, anchor: &LedgerAnchor) -> Result<bool, LedgerError> {
        let check = self.verify_chain()?;
        if !check.valid || check.event_count < anchor.event_count {
            return Ok(false);
        }
        if anchor.event_count == 0 {
            return Ok(anchor.head_hash == GENESIS_HASH);
        }
        let mut stmt = self
            .conn
            .prepare("SELECT event_hash FROM events ORDER BY seq ASC LIMIT 1 OFFSET ?1")?;
        let mut rows = stmt.query(params![(anchor.event_count - 1) as i64])?;
        if let Some(row) = rows.next()? {
            let at_anchor: String = row.get(0)?;
            Ok(at_anchor == anchor.head_hash)
        } else {
            Ok(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_verifies_chain_anchors_and_detects_tampering() {
        let ledger = AuditLedger::in_memory().expect("open");
        ledger
            .append("sess-1", "INVITE_CREATED", &json!({"mailbox": "abc"}))
            .expect("append 1");
        ledger
            .append("sess-1", "FRAME_SENT", &json!({"seq": 1}))
            .expect("append 2");

        let ok = ledger.verify_chain().expect("verify");
        assert!(ok.valid);
        assert_eq!(ok.event_count, 2);

        let anchor = ledger.export_anchor().expect("anchor");
        ledger
            .append("sess-1", "RECEIPT_SEALED", &json!({"pact_id": "pact-1"}))
            .expect("append 3");
        assert!(ledger.verify_anchor(&anchor).expect("anchor ok"));

        // Directly tamper with row 1 in SQLite -> verification must fail!
        ledger
            .conn
            .execute(
                "UPDATE events SET payload_json = '{\"mailbox\":\"hacked\"}' WHERE seq = 1",
                [],
            )
            .expect("tamper");
        let broken = ledger.verify_chain().expect("verify broken");
        assert!(!broken.valid);
        assert!(broken.failure_reason.is_some());
        assert!(!ledger.verify_anchor(&anchor).expect("anchor broken"));
    }
}
