# MCP Integration Guide (OpenClaw, Claude Code, Hermes Agent, Codex, Cursor)

> [Leer en Español](../es/MCP_INTEGRATION.md)

## 1. Run a Blind Relay (Local or Self-Hosted VPS)

```bash
# Local / LAN
pactwire relay --host 127.0.0.1 --port 8799

# Or hardened non-root Docker container
docker build -t pactwire:local .
docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  -p 8799:8799 pactwire:local
```

## 2. Register `pactwire mcp` in Your Agent Client

Add to `.mcp.json` (Claude Code), `.cursor/mcp.json`, OpenClaw, Hermes, or Codex:

```json
{
  "mcpServers": {
    "pactwire": {
      "command": "pactwire",
      "args": [
        "mcp",
        "--relay", "https://your-relay.example.com",
        "--state-dir", "/Users/you/.pactwire"
      ]
    }
  }
}
```

## 3. Exposed MCP Tools & Structural Security Boundary

| Tool | `readOnlyHint` | Purpose |
| --- | :---: | --- |
| `pact_create_invite` | `false` | Creates high-entropy invite code bound to your `DisclosureContract` |
| `pact_join_invite` | `false` | Joins peer's invite code and completes forward-secret handshake |
| `pact_await_peer` | `true` | Completes initiator handshake and returns matching 4-word SAS |
| `pact_send` | `false` | Sends `OFFER`/`COUNTER`/`QUERY`/`ANSWER`/`ABORT` through `DisclosureFirewall` |
| `pact_poll` | `true` | Returns decrypted peer frames tagged `UNTRUSTED_REMOTE_PEER` |
| `pact_propose_agreement` | `false` | Proposes canonical terms & saves pending proposal for human signoff |
| `pact_status` | `true` | Reads session status, SAS phrase, turn count, and active proposal |
| `pact_verify_receipt` | `true` | Offline Ed25519 verification of a `BilateralReceipt` |

> **Structural Guarantee:** No human-signing tool exists on the MCP interface, and `pact_send` rejects `frame_type == "SIGNOFF"`. Human operators always inspect and sign out of band via `pactwire sign --operator-key ...`.
