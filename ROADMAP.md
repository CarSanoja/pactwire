# Roadmap

> [Leer en Español](docs/es/ROADMAP.md)

## `v0.1.0` — Python Reference Baseline *(Tagged)*

- [x] Forward-secret `X25519` + `Ed25519` + `Scrypt` + directional `ChaCha20-Poly1305` E2E protocol (`pactwire-v1`)
- [x] Zero-knowledge blind HTTP relay, single-turn `DisclosureFirewall`, bilateral Ed25519 receipts, stdio MCP server, and H1–H6 break-it suite

## `v0.2.0` — SOTA Single-Binary Rust Architecture *(Current)*

- [x] Complete `#![forbid(unsafe_code)]` Rust single-binary rewrite (`zeroize` deterministic RAM wiping, RustCrypto/Dalek primitives)
- [x] Per-frame symmetric `HKDF-SHA256` chain ratcheting (**H7 / `ATK-13`**) and fixed power-of-2 bucket padding (`512..131072 B`, **H7 / `PAD-01`**)
- [x] Seamless out-of-band bilateral human signoff wire flow (`SignoffQueue` SQLite WAL + `pactwire sign` + `pact_await_signoff`)
- [x] Multi-turn cumulative sliding-window DLP (`ATK-11` split-turn & split-Base64) + inbound peer-taint echo guard (`ATK-12`)
- [x] 550-case deterministic seeded protocol, crypto, firewall, relay, and receipt fuzzer (`tests/fuzz_protocol.rs`)
- [x] Async `tokio`/`axum` blind relay (`Notify`-based zero-thread long-polling), interactive CLI (`invite`/`join`/`init`), 5 built-in audited contract packs, optional live LLM runner (`pactwire agent`), and hardened `script-src 'self'` 3-column workbench (`pactwire ui`)

## `v0.3.0` — Hardware Signoff, Direct NAT Traversal & Federated Relays *(Next)*

- [ ] Passkey / WebAuthn / YubiKey FIDO2 hardware-backed operator signoff (eliminating local `operator.key` file exposure)
- [ ] Optional direct P2P hole-punching transport (QUIC / WebRTC DataChannel) with automatic blind-relay fallback
- [ ] Multi-hop / federated blind relays to obscure client IP addresses and timing correlation
- [ ] Crates.io & Homebrew formula automated release channels (`brew install CarSanoja/tap/pactwire`)
