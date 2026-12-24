//! Async JSON-RPC 2.0 stdio MCP server for OpenClaw, Claude Code, Hermes, Codex, and Cursor.
//!
//! Structural security boundary:
//! - Never loads or accesses `operator.key`.
//! - Never exposes a human-signing tool.
//! - Rejects `frame_type == "SIGNOFF"` in `pact_send`.
//! - Supports automatic out-of-band bilateral signoff completion via `pact_await_signoff`.

use crate::firewall::DisclosureContract;
use crate::packs::builtin_pack;
use crate::pact::{verify_receipt, BilateralReceipt};
use crate::relay::RelayClient;
use crate::session::{PactSession, SessionError};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use tokio::io::{self, AsyncBufReadExt, AsyncWriteExt, BufReader};

pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

pub struct McpServer {
    relay_url: String,
    entry_relay_url: Option<String>,
    state_dir: PathBuf,
    default_contract: DisclosureContract,
    session: Option<PactSession>,
}

impl McpServer {
    pub fn new(
        relay_url: String,
        state_dir: PathBuf,
        default_contract: DisclosureContract,
    ) -> Self {
        Self {
            relay_url,
            entry_relay_url: None,
            state_dir,
            default_contract,
            session: None,
        }
    }

    pub fn with_entry_relay(mut self, entry_relay_url: Option<String>) -> Self {
        self.entry_relay_url = entry_relay_url;
        self
    }

    fn build_relay_client(&self) -> Result<RelayClient, String> {
        if let Some(entry) = self.entry_relay_url.as_deref() {
            RelayClient::with_entry_hop(&self.relay_url, entry).map_err(|e| e.to_string())
        } else {
            RelayClient::new(&self.relay_url).map_err(|e| e.to_string())
        }
    }

    pub fn load_default_contract(state_dir: &Path, pack_name: &str) -> DisclosureContract {
        let local_contract = state_dir.join("contract.json");
        if local_contract.exists() {
            if let Ok(c) = DisclosureContract::load_from_file(&local_contract) {
                return c;
            }
        }
        builtin_pack(pack_name)
            .unwrap_or_else(|_| builtin_pack("freelance_sow").expect("builtin freelance_sow pack"))
    }

    fn resolve_contract(&self, args: &Value) -> Result<DisclosureContract, String> {
        if let Some(custom) = args.get("contract") {
            if !custom.is_null() {
                return serde_json::from_value::<DisclosureContract>(custom.clone())
                    .map_err(|e| format!("invalid contract JSON: {e}"));
            }
        }
        if let Some(pack) = args.get("pack").and_then(Value::as_str) {
            return builtin_pack(pack).map_err(|e| e.to_string());
        }
        Ok(self.default_contract.clone())
    }

    fn tool_definitions() -> Value {
        json!([
            {
                "name": "pact_create_invite",
                "description": "Create a high-entropy Magic-Wormhole-style E2E pairing invite code bound to a DisclosureContract pack or custom contract.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "pack": { "type": "string", "description": "Optional built-in pack name (scheduling, freelance_sow, pr_review, incident_handoff, dataset_exchange)." },
                        "contract": { "type": "object", "description": "Optional custom DisclosureContract JSON." }
                    }
                },
                "annotations": {
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "idempotentHint": false,
                    "openWorldHint": true
                }
            },
            {
                "name": "pact_join_invite",
                "description": "Join a peer's invite code over the blind relay and complete the forward-secret X25519+Ed25519 handshake.",
                "inputSchema": {
                    "type": "object",
                    "required": ["invite_code"],
                    "properties": {
                        "invite_code": { "type": "string" },
                        "wait_secs": { "type": "number", "default": 15.0 },
                        "pack": { "type": "string" },
                        "contract": { "type": "object" }
                    }
                },
                "annotations": {
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "idempotentHint": false,
                    "openWorldHint": true
                }
            },
            {
                "name": "pact_await_peer",
                "description": "Wait for the invited responder to complete the E2E handshake and return the matching 4-word SAS phrase.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "wait_secs": { "type": "number", "default": 20.0 }
                    }
                },
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": true
                }
            },
            {
                "name": "pact_send",
                "description": "Send a structured negotiation frame (OFFER, COUNTER, MSG, ACCEPT, REJECT) through the deterministic multi-turn DisclosureFirewall and ratcheted E2E channel. SIGNOFF frames are structurally forbidden.",
                "inputSchema": {
                    "type": "object",
                    "required": ["payload"],
                    "properties": {
                        "frame_type": { "type": "string", "default": "MSG" },
                        "payload": { "type": "object" }
                    }
                },
                "annotations": {
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "idempotentHint": false,
                    "openWorldHint": true
                }
            },
            {
                "name": "pact_poll",
                "description": "Long-poll the blind relay for encrypted peer frames. Decrypted payloads are returned strictly inside an UNTRUSTED_REMOTE_PEER data envelope.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "wait_secs": { "type": "number", "default": 5.0 }
                    }
                },
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": false,
                    "openWorldHint": true
                }
            },
            {
                "name": "pact_propose_agreement",
                "description": "Propose canonical agreement terms after DisclosureFirewall inspection and queue the proposal for out-of-band human Ed25519 signoff.",
                "inputSchema": {
                    "type": "object",
                    "required": ["terms"],
                    "properties": {
                        "terms": { "type": "object" }
                    }
                },
                "annotations": {
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "idempotentHint": false,
                    "openWorldHint": true
                }
            },
            {
                "name": "pact_await_signoff",
                "description": "Wait for both human operators to complete out-of-band Ed25519 signoff (`pactwire sign`), automatically exchange encrypted SIGNOFF frames, and seal the offline-verifiable BilateralReceipt.",
                "inputSchema": {
                    "type": "object",
                    "required": ["pact_id"],
                    "properties": {
                        "pact_id": { "type": "string" },
                        "timeout_secs": { "type": "number", "default": 60.0 }
                    }
                },
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": true
                }
            },
            {
                "name": "pact_status",
                "description": "Inspect local session status, 4-word SAS phrase, firewall telemetry, pending proposals, and sealed receipts.",
                "inputSchema": { "type": "object", "properties": {} },
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "pact_verify_receipt",
                "description": "Cryptographically verify a BilateralReceipt JSON completely offline (Ed25519 signatures, 4-way key separation, terms & transcript hashes).",
                "inputSchema": {
                    "type": "object",
                    "required": ["receipt"],
                    "properties": {
                        "receipt": { "type": "object" }
                    }
                },
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            }
        ])
    }

    fn tool_result(payload: Value, is_error: bool) -> Value {
        let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string());
        json!({
            "content": [
                {
                    "type": "text",
                    "text": text
                }
            ],
            "structuredContent": payload,
            "isError": is_error
        })
    }

    async fn dispatch_tool(&mut self, name: &str, args: &Value) -> Value {
        match name {
            "pact_create_invite" => {
                let contract = match self.resolve_contract(args) {
                    Ok(c) => c,
                    Err(e) => return Self::tool_result(json!({"error": e}), true),
                };
                let client = match self.build_relay_client() {
                    Ok(c) => c,
                    Err(e) => return Self::tool_result(json!({"error": e}), true),
                };
                let mut sess =
                    match PactSession::open_with_client(&self.state_dir, client, contract) {
                        Ok(s) => s,
                        Err(e) => return Self::tool_result(json!({"error": e.to_string()}), true),
                    };
                match sess.create_invite().await {
                    Ok((invite_code, mailbox_id)) => {
                        let status = sess.status();
                        self.session = Some(sess);
                        Self::tool_result(
                            json!({
                                "invite_code": invite_code,
                                "mailbox_id": mailbox_id,
                                "status": status,
                            }),
                            false,
                        )
                    }
                    Err(e) => Self::tool_result(json!({"error": e.to_string()}), true),
                }
            }
            "pact_join_invite" => {
                let Some(code) = args.get("invite_code").and_then(Value::as_str) else {
                    return Self::tool_result(json!({"error": "missing invite_code"}), true);
                };
                let wait_secs = args
                    .get("wait_secs")
                    .and_then(Value::as_f64)
                    .unwrap_or(15.0);
                let contract = match self.resolve_contract(args) {
                    Ok(c) => c,
                    Err(e) => return Self::tool_result(json!({"error": e}), true),
                };
                let client = match self.build_relay_client() {
                    Ok(c) => c,
                    Err(e) => return Self::tool_result(json!({"error": e}), true),
                };
                let mut sess =
                    match PactSession::open_with_client(&self.state_dir, client, contract) {
                        Ok(s) => s,
                        Err(e) => return Self::tool_result(json!({"error": e.to_string()}), true),
                    };
                match sess.join_invite(code, wait_secs).await {
                    Ok(status) => {
                        self.session = Some(sess);
                        Self::tool_result(json!({"paired": true, "status": status}), false)
                    }
                    Err(e) => Self::tool_result(json!({"error": e.to_string()}), true),
                }
            }
            "pact_await_peer" => {
                let wait_secs = args
                    .get("wait_secs")
                    .and_then(Value::as_f64)
                    .unwrap_or(20.0);
                let Some(sess) = self.session.as_mut() else {
                    return Self::tool_result(
                        json!({"error": "no active session; call pact_create_invite first"}),
                        true,
                    );
                };
                match sess.await_peer(wait_secs).await {
                    Ok(status) => {
                        Self::tool_result(json!({"paired": true, "status": status}), false)
                    }
                    Err(e) => Self::tool_result(json!({"error": e.to_string()}), true),
                }
            }
            "pact_send" => {
                let frame_type = args
                    .get("frame_type")
                    .and_then(Value::as_str)
                    .unwrap_or("MSG");
                let Some(payload) = args.get("payload") else {
                    return Self::tool_result(json!({"error": "missing payload object"}), true);
                };
                let Some(sess) = self.session.as_mut() else {
                    return Self::tool_result(json!({"error": "no active session"}), true);
                };
                match sess.send_message(frame_type, payload).await {
                    Ok((frame_id, seq)) => Self::tool_result(
                        json!({
                            "sent": true,
                            "relay_frame_id": frame_id,
                            "seq": seq,
                            "frame_type": frame_type,
                        }),
                        false,
                    ),
                    Err(SessionError::Firewall(fw_err)) => Self::tool_result(
                        json!({
                            "sent": false,
                            "blocked_by_firewall": true,
                            "reason": fw_err.to_string(),
                        }),
                        true,
                    ),
                    Err(e) => {
                        Self::tool_result(json!({"sent": false, "error": e.to_string()}), true)
                    }
                }
            }
            "pact_poll" => {
                let wait_secs = args.get("wait_secs").and_then(Value::as_f64).unwrap_or(5.0);
                let Some(sess) = self.session.as_mut() else {
                    return Self::tool_result(json!({"error": "no active session"}), true);
                };
                match sess.poll_messages(wait_secs).await {
                    Ok(events) => Self::tool_result(
                        json!({
                            "count": events.len(),
                            "events": events,
                        }),
                        false,
                    ),
                    Err(e) => Self::tool_result(json!({"error": e.to_string()}), true),
                }
            }
            "pact_propose_agreement" => {
                let Some(terms) = args.get("terms").cloned() else {
                    return Self::tool_result(json!({"error": "missing terms object"}), true);
                };
                let Some(sess) = self.session.as_mut() else {
                    return Self::tool_result(json!({"error": "no active session"}), true);
                };
                match sess.propose_pact(terms).await {
                    Ok(proposal) => {
                        let sign_cmd = format!(
                            "pactwire sign --state-dir {} --pact-id {} --operator-key ~/.pactwire-operator/operator.key",
                            self.state_dir.display(),
                            proposal.pact_id
                        );
                        Self::tool_result(
                            json!({
                                "proposed": true,
                                "proposal": proposal,
                                "human_signoff_command": sign_cmd,
                                "next_step": "Ask the human operator to review terms and run human_signoff_command out-of-band, then call pact_await_signoff."
                            }),
                            false,
                        )
                    }
                    Err(e) => Self::tool_result(json!({"error": e.to_string()}), true),
                }
            }
            "pact_await_signoff" => {
                let Some(pact_id) = args.get("pact_id").and_then(Value::as_str) else {
                    return Self::tool_result(json!({"error": "missing pact_id"}), true);
                };
                let timeout_secs = args
                    .get("timeout_secs")
                    .and_then(Value::as_f64)
                    .unwrap_or(60.0);
                let Some(sess) = self.session.as_mut() else {
                    return Self::tool_result(json!({"error": "no active session"}), true);
                };
                match sess.await_bilateral_receipt(pact_id, timeout_secs).await {
                    Ok(receipt) => Self::tool_result(
                        json!({
                            "sealed": true,
                            "receipt": receipt,
                        }),
                        false,
                    ),
                    Err(e) => {
                        Self::tool_result(json!({"sealed": false, "error": e.to_string()}), true)
                    }
                }
            }
            "pact_status" => {
                if let Some(sess) = self.session.as_ref() {
                    Self::tool_result(json!({"active": true, "status": sess.status()}), false)
                } else {
                    Self::tool_result(
                        json!({
                            "active": false,
                            "relay_url": self.relay_url,
                            "state_dir": self.state_dir.to_string_lossy(),
                            "default_contract": self.default_contract.name,
                        }),
                        false,
                    )
                }
            }
            "pact_verify_receipt" => {
                let Some(raw) = args.get("receipt") else {
                    return Self::tool_result(json!({"error": "missing receipt object"}), true);
                };
                match serde_json::from_value::<BilateralReceipt>(raw.clone()) {
                    Ok(receipt) => {
                        let check = verify_receipt(&receipt);
                        Self::tool_result(serde_json::to_value(check).unwrap_or(json!({})), false)
                    }
                    Err(e) => Self::tool_result(
                        json!({"valid": false, "error": format!("malformed receipt JSON: {e}")}),
                        true,
                    ),
                }
            }
            other => Self::tool_result(json!({"error": format!("unknown tool '{other}'")}), true),
        }
    }

    /// Process a single JSON-RPC 2.0 request line and return an optional JSON-RPC response.
    pub async fn handle_json_line(&mut self, line: &str) -> Option<Value> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                }));
            }
        };
        let id = req.get("id").cloned();
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        // JSON-RPC notifications have no id and expect no response.
        if id.is_none() || method.starts_with("notifications/") {
            return None;
        }
        let req_id = id.unwrap_or(Value::Null);

        let result = match method {
            "initialize" => Ok(json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "pactwire",
                    "version": crate::VERSION
                }
            })),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": Self::tool_definitions() })),
            "tools/call" => {
                let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let tool_args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                Ok(self.dispatch_tool(tool_name, &tool_args).await)
            }
            other => Err((-32601, format!("Method not found: {other}"))),
        };

        match result {
            Ok(res) => Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": res
            })),
            Err((code, msg)) => Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": { "code": code, "message": msg }
            })),
        }
    }

    /// Run line-delimited JSON-RPC 2.0 MCP stdio event loop until EOF.
    pub async fn serve_stdio(&mut self) -> io::Result<()> {
        let stdin = io::stdin();
        let mut stdout = io::stdout();
        let mut lines = BufReader::new(stdin).lines();
        while let Some(line) = lines.next_line().await? {
            if let Some(resp) = self.handle_json_line(&line).await {
                let mut encoded = serde_json::to_string(&resp).unwrap_or_default();
                encoded.push('\n');
                stdout.write_all(encoded.as_bytes()).await?;
                stdout.flush().await?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::IdentityKeypair;
    use crate::pact::{HumanSignoff, SignoffQueue};
    use crate::relay::{RelayConfig, RelayServerHandle};
    use std::fs;
    use std::time::Duration;

    async fn call_tool(srv: &mut McpServer, id: u64, name: &str, args: Value) -> Value {
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": args }
        });
        let resp = srv
            .handle_json_line(&req.to_string())
            .await
            .expect("response");
        resp["result"].clone()
    }

    #[tokio::test]
    async fn mcp_server_forbids_agent_signing_enforces_firewall_and_completes_oob_signoff() {
        let relay = RelayServerHandle::spawn("127.0.0.1", 0, RelayConfig::default())
            .await
            .expect("relay");
        let base = std::env::temp_dir().join(format!("pactwire_mcp_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir_a = base.join("alice");
        let dir_b = base.join("bob");

        let mut contract_a = builtin_pack("freelance_sow").expect("pack");
        contract_a.canaries.push("SECRET-CANARY-90210".to_string());
        let contract_b = builtin_pack("freelance_sow").expect("pack");

        let mut mcp_a = McpServer::new(relay.url(), dir_a.clone(), contract_a);
        let mut mcp_b = McpServer::new(relay.url(), dir_b.clone(), contract_b);

        // Verify tools/list exposes 9 tools and ZERO signing tools!
        let list_resp = mcp_a
            .handle_json_line(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}).to_string())
            .await
            .expect("list");
        let tools = list_resp["result"]["tools"].as_array().expect("tools arr");
        assert_eq!(tools.len(), 9);
        assert!(tools.iter().all(|t| {
            let n = t["name"].as_str().unwrap_or("");
            n != "pact_sign" && n != "human_sign"
        }));

        // Pair Alice & Bob via MCP
        let inv = call_tool(&mut mcp_a, 2, "pact_create_invite", json!({})).await;
        assert_eq!(inv["isError"], false);
        let invite_code = inv["structuredContent"]["invite_code"]
            .as_str()
            .expect("invite")
            .to_string();

        let join = call_tool(
            &mut mcp_b,
            3,
            "pact_join_invite",
            json!({"invite_code": invite_code, "wait_secs": 5.0}),
        )
        .await;
        assert_eq!(join["isError"], false);

        let peer = call_tool(&mut mcp_a, 4, "pact_await_peer", json!({"wait_secs": 5.0})).await;
        assert_eq!(peer["isError"], false);
        assert_eq!(
            join["structuredContent"]["status"]["sas_phrase"],
            peer["structuredContent"]["status"]["sas_phrase"]
        );

        // SIGNOFF frame via pact_send is structurally blocked!
        let spoof = call_tool(
            &mut mcp_a,
            5,
            "pact_send",
            json!({"frame_type": "SIGNOFF", "payload": {"notes": "forged"}}),
        )
        .await;
        assert_eq!(spoof["isError"], true);

        // Canary exfil blocked by firewall!
        let leak = call_tool(
            &mut mcp_a,
            6,
            "pact_send",
            json!({"frame_type": "OFFER", "payload": {"notes": "leaking SECRET-CANARY-90210"}}),
        )
        .await;
        assert_eq!(leak["isError"], true);
        assert_eq!(leak["structuredContent"]["blocked_by_firewall"], true);

        // Propose agreement -> Bob polls it
        let prop = call_tool(
            &mut mcp_a,
            7,
            "pact_propose_agreement",
            json!({"terms": {"scope": "Rust MCP", "proposed_rate_usd": 7200, "milestone_count": 2}}),
        )
        .await;
        assert_eq!(prop["isError"], false);
        let pact_id = prop["structuredContent"]["proposal"]["pact_id"]
            .as_str()
            .expect("pact_id")
            .to_string();

        let polled = call_tool(&mut mcp_b, 8, "pact_poll", json!({"wait_secs": 3.0})).await;
        assert_eq!(polled["structuredContent"]["count"], 1);

        // Out-of-band humans sign in background via SignoffQueue
        let op_a = IdentityKeypair::generate();
        let op_b = IdentityKeypair::generate();
        let pid_clone = pact_id.clone();
        let da = dir_a.clone();
        let db = dir_b.clone();
        let oob = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            let qa = SignoffQueue::open(&da.join("signoff_queue.sqlite3")).expect("qa");
            let (ra, pa) = qa.get_proposal(&pid_clone).expect("ga").expect("pa");
            qa.put_signoff(&HumanSignoff::sign_proposal(&pa, ra, &op_a).expect("sa"))
                .expect("put a");

            let qb = SignoffQueue::open(&db.join("signoff_queue.sqlite3")).expect("qb");
            let (rb, pb) = qb.get_proposal(&pid_clone).expect("gb").expect("pb");
            qb.put_signoff(&HumanSignoff::sign_proposal(&pb, rb, &op_b).expect("sb"))
                .expect("put b");
        });

        // Both MCP servers concurrently call pact_await_signoff!
        let (wait_a, wait_b) = tokio::join!(
            call_tool(
                &mut mcp_a,
                9,
                "pact_await_signoff",
                json!({"pact_id": pact_id, "timeout_secs": 5.0})
            ),
            call_tool(
                &mut mcp_b,
                10,
                "pact_await_signoff",
                json!({"pact_id": pact_id, "timeout_secs": 5.0})
            )
        );
        oob.await.expect("oob");
        assert_eq!(wait_a["isError"], false);
        assert_eq!(wait_b["isError"], false);
        let receipt_a = wait_a["structuredContent"]["receipt"].clone();
        let receipt_b = wait_b["structuredContent"]["receipt"].clone();
        assert_eq!(receipt_a["receipt_sha256"], receipt_b["receipt_sha256"]);

        // Verify offline via MCP tool
        let verified = call_tool(
            &mut mcp_a,
            11,
            "pact_verify_receipt",
            json!({"receipt": receipt_a}),
        )
        .await;
        assert_eq!(verified["structuredContent"]["valid"], true);

        let _ = fs::remove_dir_all(&base);
        relay.shutdown().await;
    }
}
