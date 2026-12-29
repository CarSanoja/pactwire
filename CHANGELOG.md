# Changelog

All notable changes to Pactwire will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.2] - 2026-12-29

### Changed

- Updated the direct `base64` dependency from 0.22.1 to 0.23.1 ([#2](https://github.com/CarSanoja/pactwire/pull/2)).
- Updated the Docker build image from Rust 1.95 to Rust 1.100 on Debian Bookworm and kept the image pinned by digest ([#1](https://github.com/CarSanoja/pactwire/pull/1)).

## [0.3.1] - 2026-12-24

### Security & Supply-Chain Hardening

- **Zero RUSTSEC Advisories (`cargo audit` clean across 228 crates):** Upgraded to the 2026 RustCrypto & SQLite stack (`ed25519-dalek 3.0`, `x25519-dalek 3.0` / `curve25519-dalek 5.1.0`, `p256 0.14` / `crypto-bigint 0.7.12`, `chacha20poly1305 0.11`, `scrypt 0.12`, `hkdf 0.13`, `sha2 0.11`, `rusqlite 0.44` / `libsqlite3-sys 0.41.0`) and replaced unmaintained `chrono` + `rand` with zero-dependency stdlib RFC 3339 timestamps and direct OS CSPRNG (`getrandom 0.4`). Resolves `RUSTSEC-2026-0387`, `RUSTSEC-2026-0459`, `RUSTSEC-2026-0543`, and `RUSTSEC-2026-0620`.
- **Zero CodeQL (Rust) Alerts:** Eliminated all zero-initialized cryptographic nonce/salt literals (`csprng_array` + SHA-256/TLS 1.3-style IV-XORed nonces) and removed sensitive env-var / test-secret interpolation from error and panic messages.
- **OpenSSF Scorecard Hardening:** Pinned `Dockerfile` base images (`rust:1.95-slim-bookworm` and `debian:bookworm-slim`) by immutable SHA-256 digests, added `.github/dependabot.yml` (weekly `cargo`, `github-actions`, and `docker` updates), and added direct Private Vulnerability Reporting links to `SECURITY.md` and `docs/es/SECURITY.md`.
- **MSRV Alignment:** Updated `package.rust-version` to `1.89` to match `rusqlite 0.44`.

## [0.3.0] - 2026-12-24

### Added (Full SOTA Completion — `pactwire-v3`, `4.2 MB` Single Binary)

- **Dual-Directional Asymmetric `X25519` Double Ratchet (`src/crypto.rs`, Hypothesis H8):** Per-turnaround `X25519` DH key rotation mixed into independent directional root keys (`KDF_RK`), 1-slot grace window for simultaneous crossing frames (`ATK-14b`), atomic rollback on failed decrypts, and cryptographically verified post-compromise self-healing after full symmetric state theft (`ATK-14`).
- **Hardware WebAuthn P-256 (`ES256`), macOS Keychain & Encrypted Scrypt Keystore (`src/hardware.rs`, `src/pact.rs`, Hypothesis H9):** Full offline W3C WebAuthn L2 `ECDSA-P256-SHA256` verifier (`rpIdHash`, `UP`/`UV` flags, `clientDataJSON.challenge`), localhost Touch ID / Passkey / YubiKey ceremony (`pactwire sign --webauthn`), OS-locked macOS Keychain backend (`--keychain`), and `Scrypt(log_n=15)` + `ChaCha20-Poly1305` passphrase-encrypted keystore (`--encrypted`).
- **2-Hop `X25519` Onion Blind Relay & Direct P2P Transport (`src/relay.rs`, `src/mcp.rs`, `src/main.rs`, Hypothesis H10):** Sealed `POST /v1/forward` hop separating client IP (entry relay, `0` mailboxes stored) from mailbox state (exit relay) with strict `--allow-forward` SSRF allowlist (`403 Forbidden`, `ATK-17`), plus direct P2P mode (`--direct-bind` / `--direct-url`) with automatic blind-relay NAT fallback (`P2P-01`).
- **1,000-Case Deterministic Fuzzer & 4 `cargo-fuzz`/libFuzzer Targets (`tests/fuzz_protocol.rs`, `fuzz/`, `.github/workflows/fuzz.yml`):** Expanded CI fuzzer to `1,000` reproducible mutations (`0` panics, `0` desyncs, `0` bypasses) and added 4 coverage-guided libFuzzer harnesses (`fuzz_handshake`, `fuzz_ratchet_frame`, `fuzz_firewall`, `fuzz_receipt_webauthn`).

## [0.2.0] - 2026-12-24

### Added & Changed (Single-Binary SOTA Rust Rewrite — `pactwire-v2`)

- Complete `#![forbid(unsafe_code)]` Rust single-binary rewrite (`zeroize`, `tokio`/`axum` async blind relay, `rustls`, bundled SQLite WAL), per-frame `HKDF-SHA256` chain ratchet (`ATK-13`), power-of-2 bucket padding (`PAD-01`), 32 KiB multi-turn DLP (`ATK-11`), inbound peer-taint echo guard (`ATK-12`), OOB SQLite `SignoffQueue` + `pact_await_signoff`, 5 contract packs (`pactwire init`), optional live LLM negotiator (`pactwire agent`), and hardened `script-src 'self'` 3-column workbench (`pactwire ui`).

## [0.1.0] - 2026-12-24

### Added

- Initial Python reference implementation (`pactwire-v1`) with PyCA `cryptography`, blind HTTP relay, single-turn `DisclosureFirewall`, bilateral Ed25519 receipts, stdio MCP server, H1–H6 break-it suite (`11/11` blocked), and local workbench UI.
