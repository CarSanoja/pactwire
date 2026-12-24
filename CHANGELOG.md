# Changelog

All notable changes to Pactwire will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-24

### Added

- **E2E Cryptographic Engine (`pactwire.crypto`):** Audited PyCA `cryptography` implementation of `pactwire-v1` (high-entropy pairing codes, `HKDF-SHA256` opaque mailbox IDs, `Scrypt`-stretched handshake AEAD, ephemeral `X25519` forward secrecy, `Ed25519` identity signatures, directional `ChaCha20-Poly1305` framing with strict monotonic 64-bit sequence nonces and AAD binding, and 4-word SAS fingerprints).
- **Zero-Knowledge Blind Mailbox Relay (`pactwire.relay`):** Self-hostable bounded-memory HTTP relay with write-once handshake slots, TTL eviction, per-IP rate limiting, and stdlib `http.client` client.
- **Deterministic Outbound Disclosure Firewall (`pactwire.firewall`):** Fail-closed field allowlists, finite numeric commitment bounds, and linear `O(n)` anti-evasion DLP (raw, Base64, hex, double-URL, Unicode escapes, zero-width stripping) plus untrusted peer envelope tagging.
- **Bilateral Human-Signed Receipts & Audit Ledger (`pactwire.pact`, `pactwire.session`, `pactwire.ledger`):** Separate Ed25519 human signoff (`pactwire sign`), offline receipt verification (`pactwire verify`), and SHA-256 hash-chained SQLite ledger with external WORM checkpoint anchoring (`pactwire audit anchor`).
- **Plug-and-Play MCP Server (`pactwire.mcp_server`):** Stdio JSON-RPC 2.0 MCP server for OpenClaw, Hermes Agent, Claude Code, Codex, and Cursor structurally isolated from human signing keys.
- **Adversarial Break-It Suite & Local Workbench (`pactwire.redteam`, `pactwire.ui`, `pactwire.cli`):** Live H1–H6 hypothesis verifier (`pactwire redteam`), offline demo (`pactwire demo`), and hardened local 3-column E2E negotiation workbench (`pactwire ui`).
