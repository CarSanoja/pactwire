# Roadmap

> [Leer en Español](docs/es/ROADMAP.md)

## `v0.1.0` — Python Reference Baseline *(Tagged)*

- [x] Forward-secret `X25519` + `Ed25519` + `Scrypt` + directional `ChaCha20-Poly1305` E2E protocol (`pactwire-v1`)
- [x] Blind HTTP relay, single-turn `DisclosureFirewall`, bilateral Ed25519 receipts, MCP server, H1–H6 suite

## `v0.2.0` — Single-Binary Rust SOTA Core *(Tagged)*

- [x] Complete `#![forbid(unsafe_code)]` Rust single-binary rewrite (`zeroize`, `tokio`/`axum` async relay, `rustls`, bundled SQLite WAL)
- [x] Per-frame `HKDF-SHA256` ratchet (`ATK-13`), power-of-2 bucket padding (`PAD-01`), 32 KiB multi-turn DLP (`ATK-11`), peer-taint echo guard (`ATK-12`), OOB `SignoffQueue` + `pact_await_signoff`, 5 contract packs (`pactwire init`), and `pactwire agent` live LLM runner

## `v0.3.0` — Full Double Ratchet, Hardware WebAuthn P-256, 2-Hop Onion & libFuzzer *(Current)*

- [x] Dual-Directional Asymmetric `X25519` Double Ratchet with post-compromise self-healing and crossing-frame safety (**H8 / `ATK-14`**)
- [x] Passphrase-encrypted `Scrypt(2^15)` keystore (`--encrypted`), macOS Keychain (`--keychain`), and offline-verified W3C WebAuthn / Touch ID / Passkey / YubiKey P-256 (`ES256`) hardware signoff (**H9 / `ATK-15`, `ATK-16`**)
- [x] 2-hop `X25519` onion blind relay forwarding (`POST /v1/forward` with `403` SSRF allowlist) + Direct P2P listener & automatic blind-relay fallback (**H10 / `ATK-17`, `P2P-01`**)
- [x] `1,000`-case deterministic fuzzer (`tests/fuzz_protocol.rs`) + `4` `cargo-fuzz`/libFuzzer coverage-guided harnesses (`fuzz/fuzz_targets/`) + `.github/workflows/fuzz.yml`

## `v0.4.0` — Distribution & Federated Ecosystem *(Next)*

- [ ] Crates.io (`cargo install pactwire`) and Homebrew tap (`brew install CarSanoja/tap/pactwire`)
- [ ] Optional UDP/QUIC STUN/ICE NAT hole-punching module for direct WAN peer connections without port forwarding
- [ ] Post-quantum hybrid KEM (`ML-KEM-768` + `X25519`) handshake option
