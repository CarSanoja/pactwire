# MCP Integration Guide (OpenClaw, Claude Code, Hermes Agent, Codex, Cursor)

> [Leer en Español](../es/MCP_INTEGRATION.md)

## 1. One-Command Workspace & Client Setup

```bash
# Scaffold .pactwire/contract.json + client MCP config in one command:
pactwire init --client claude   --pack freelance_sow --relay http://127.0.0.1:8799
# Supported --client values: claude, openclaw, hermes, cursor, codex
# Supported --pack values:   scheduling, freelance_sow, pr_review, incident_handoff, dataset_exchange
```

## 2. Run a Zero-Knowledge Blind Relay (Async `tokio`/`axum`)

```bash
# Local / LAN
pactwire relay --host 127.0.0.1 --port 8799

# Or hardened non-root Rust Docker container (uid 10001, read-only rootfs)
docker build -t pactwire:local .
docker run --rm --read-only --tmpfs /tmp --cap-drop=ALL --security-opt=no-new-privileges \
  -p 8799:8799 pactwire:local
```

## 3. Exposed MCP Tools (`9` Tools · Structural Signing Isolation)

| Tool | `readOnlyHint` | Purpose |
| --- | :---: | --- |
| `pact_create_invite` | `false` | Creates `~116-bit` invite code bound to a built-in pack or custom `DisclosureContract` |
| `pact_join_invite` | `false` | Joins peer invite code and completes forward-secret `X25519+Ed25519` handshake |
| `pact_await_peer` | `true` | Waits for responder handshake and returns matching 4-word SAS phrase |
| `pact_send` | `false` | Sends `OFFER`/`COUNTER`/`MSG`/`ACCEPT`/`REJECT` through multi-turn `DisclosureFirewall` (rejects `SIGNOFF`) |
| `pact_poll` | `true` | Long-polls encrypted peer frames, updates peer-taint echo guard, tags `UNTRUSTED_REMOTE_PEER` |
| `pact_propose_agreement` | `false` | Validates canonical terms, queues proposal in OOB `SignoffQueue`, returns exact `pactwire sign` CLI command |
| `pact_await_signoff` | `true` | Watches local OOB `SignoffQueue` + relay until both humans sign, exchanges E2E `SIGNOFF`, and returns sealed `BilateralReceipt` |
| `pact_status` | `true` | Inspects SAS phrase, firewall stats, pending proposals, and sealed receipts |
| `pact_verify_receipt` | `true` | 100% offline Ed25519 verification of any `BilateralReceipt` JSON |

## 4. Seamless Out-of-Band Human Signoff Flow (Zero Copy-Paste)

1. Agent calls `pact_propose_agreement` -> writes pending proposal into `<state_dir>/signoff_queue.sqlite3` and immediately calls `pact_await_signoff`.
2. Human operator inspects the proposal and signs in a **separate terminal / OS user**:
   ```bash
   pactwire sign --state-dir /path/to/.pactwire --list
   pactwire sign --state-dir /path/to/.pactwire --pact-id pact-... --operator-key ~/.pactwire-operator/operator.key
   ```
3. The running `pactwire mcp` server automatically picks up the verified `HumanSignoff` from SQLite WAL (without ever accessing `operator.key`), encrypts it over the ratcheted E2E channel, verifies the peer's human signoff, seals `receipt.json`, and returns it cleanly to the agent.
