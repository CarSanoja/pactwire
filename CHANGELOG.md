# Changelog

All notable changes to Pactwire will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-24

### Added & Changed (Single-Binary SOTA Rust Rewrite — `pactwire-v2`)

- **Memory-Safe Single-Binary Rust Architecture (`#![forbid(unsafe_code)]`, `4.0 MB`):** Full rewrite in Rust (`rust-version = "1.88"`) using audited RustCrypto/Dalek crates (`x25519-dalek`, `ed25519-dalek`, `chacha20poly1305`, `scrypt`, `hkdf`, `sha2`, `subtle`, `zeroize`) with deterministic RAM wiping (`Zeroizing<[u8; 32]>`) and zero external runtime dependencies.
- **Per-Frame HKDF Chain Ratchet & Fixed Bucket Padding (`src/crypto.rs`, Hypothesis H7):** Symmetric per-message `HKDF-SHA256` ratchet (`ATK-13`: compromised future chain keys cannot decrypt past frames; atomic advancement prevents failed-decrypt desync) and deterministic power-of-2 bucket padding (`512 / 2048 / 8192 / 32768 / 131072 B`, `PAD-01`: hides payload lengths from the blind relay).
- **Async `tokio`/`axum` Blind Relay & `rustls` Client (`src/relay.rs`):** Zero-OS-thread `tokio::sync::Notify` long-polling relay with write-once handshake slots (`409`), sliding-window rate limiting (`429`), 256 KiB body cap, security headers, and fail-closed `http`/`https` `RelayClient` with redirects disabled.
- **Multi-Turn Cumulative DLP Firewall & Peer-Taint Echo Guard (`src/firewall.rs`, `src/packs.rs`):** Linear-time Thompson NFA/DFA `regex` engine (immune to ReDoS), 32 KiB cumulative multi-turn sliding window detecting interleaved split secrets and split Base64 (`ATK-11`), inbound peer-taint echo guard blocking echoed attacker IBANs/URLs in protected fields (`ATK-12`), plus 5 built-in audited contract packs (`scheduling`, `freelance_sow`, `pr_review`, `incident_handoff`, `dataset_exchange`) and `pactwire init` MCP scaffolding.
- **Seamless Out-of-Band Bilateral Human Signoff (`src/pact.rs`, `src/session.rs`, `src/mcp.rs`):** SQLite WAL `SignoffQueue` bridges isolated `pactwire sign` human terminals and running MCP/CLI sessions via `pact_await_signoff` without ever exposing `operator.key` to the agent; enforces 4-way key separation offline.
- **Live H1–H7 Adversarial Suite & 550-Case Deterministic Protocol Fuzzer (`src/redteam.rs`, `tests/fuzz_protocol.rs`):** `17/17` attacks blocked (`0%` ASR), `0` leaks across `20,075` raw wire bytes, `550/550` seeded fuzz mutations with 0 panics and 0 bypasses.
- **Full CLI, Live LLM Negotiator & Hardened `script-src 'self'` Workbench UI (`src/main.rs`, `src/llm.rs`, `src/ui.rs`):** Interactive cross-terminal `invite`/`join`, optional live `openai`/`anthropic`/`gemini`/`ollama` peer runner (`pactwire agent`), and strict-CSP 3-column workbench (`pactwire ui`).

## [0.1.0] - 2026-12-24

### Added

- Initial Python reference implementation (`pactwire-v1`) with PyCA `cryptography`, blind HTTP relay, single-turn `DisclosureFirewall`, bilateral Ed25519 receipts, stdio MCP server, H1–H6 break-it suite (`11/11` blocked), and local workbench UI.
