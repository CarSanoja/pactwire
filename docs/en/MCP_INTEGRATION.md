# MCP Integration Guide (OpenClaw, Claude Code, Hermes Agent, Codex, Cursor)

> [Leer en Español](../es/MCP_INTEGRATION.md)

## 1. One-Command Setup

```bash
pactwire init --client claude --pack freelance_sow --relay http://127.0.0.1:8799
# --client: claude | openclaw | hermes | cursor | codex
# --pack:   scheduling | freelance_sow | pr_review | incident_handoff | dataset_exchange
```

## 2. Run 1-Hop, 2-Hop Onion Relay, or Direct P2P

```bash
# Single blind relay
pactwire relay --host 127.0.0.1 --port 8799

# Or 2-hop X25519 onion entry relay forwarding ONLY to allowlisted exit relay (SSRF-safe)
pactwire relay --host 127.0.0.1 --port 8790 --allow-forward http://127.0.0.1:8799
pactwire mcp --relay http://127.0.0.1:8799 --entry-relay http://127.0.0.1:8790 --state-dir ~/.pactwire

# Or Direct P2P (0 third-party relay) with automatic blind-relay fallback
pactwire invite --direct-bind 0.0.0.0:8800 --pack freelance_sow
pactwire join <invite_code> --direct-url http://<peer-lan-ip>:8800 --relay http://127.0.0.1:8799
```

## 3. Hardware-Backed Out-of-Band Human Signoff (Zero Plaintext `operator.key`)

```bash
# Option A (Best): Hardware Touch ID / Passkey / YubiKey (W3C WebAuthn P-256 ES256)
pactwire sign --state-dir ~/.pactwire --pact-id pact-... --webauthn

# Option B: macOS OS-locked Keychain (0 key files on disk)
pactwire sign --state-dir ~/.pactwire --pact-id pact-... --keychain carlos-operator

# Option C: Cross-platform Scrypt(2^15)+ChaCha20-Poly1305 passphrase-encrypted keystore
export PACTWIRE_KEYSTORE_PASSPHRASE="your-long-passphrase"
pactwire sign --state-dir ~/.pactwire --pact-id pact-... --operator-key ~/.pactwire-operator/operator.key.enc --encrypted
```

The running `pactwire mcp` server (`pact_await_signoff`) automatically picks up the verified signoff from `<state_dir>/signoff_queue.sqlite3`, exchanges encrypted `SIGNOFF` frames over the X25519 Double Ratchet, and seals an offline-verifiable `receipt.json` (`pactwire verify --file receipt.json`).
