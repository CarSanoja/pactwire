# ADR-0001: `#![forbid(unsafe_code)]` Rust Core, Dual-Directional X25519 Double Ratchet & Hardware WebAuthn Signoff

- **Status:** Accepted
- **Date:** 2026-12-24
- **Author:** Carlos Eduardo Sanoja (`@CarSanoja`)

## Context

Personal AI agents negotiating over MCP require strong cryptographic confidentiality, traffic-analysis resistance, deterministic secret-leak prevention, and unforgeable human approval. A Python prototype (`v0.1.0`) proved the interaction model but faced three structural limitations:

1. **Memory hygiene & distribution friction:** Python garbage collection prevents deterministic RAM zeroization of ephemeral private keys and requires managing Python virtual environments on every host.
2. **Post-compromise & traffic-length exposure:** Static per-session keys cannot heal after symmetric key theft, and unpadded ciphertexts leak offer/payload sizes to a curious blind relay.
3. **Host-local plaintext operator keys:** An operator signing key stored unencrypted on disk next to an agent can be read if the agent gains host filesystem access.

## Decision

1. **Single-binary `#![forbid(unsafe_code)]` Rust core (`pactwire-v3`):** All cryptographic primitives (`x25519-dalek`, `ed25519-dalek`, `p256`, `chacha20poly1305`, `hkdf`, `scrypt`, `sha2`) use audited RustCrypto/Dalek crates with `Zeroizing<[u8; 32]>` RAM wipes, zero `unsafe` blocks, and direct OS CSPRNG (`getrandom`).
2. **Dual-Directional Asymmetric `X25519` Double Ratchet + Power-of-2 Bucket Padding:** Every directional turnaround mixes a fresh `X25519` keypair into independent directional root keys (`KDF_RK`) with a 1-slot grace window for simultaneous crossing frames and atomic rollback on failed decrypts; every payload pads into `{512, 2048, 8192, 32768, 131072}`-byte buckets.
3. **Hardware-backed operator signoff (`--webauthn`, `--keychain`, `--encrypted`) + 2-hop X25519 onion blind relay:** Offline verification supports W3C WebAuthn P-256 (`ES256`, checking `rpIdHash`, `UP`/`UV` flags, and `clientDataJSON.challenge`), OS Keychain storage, `Scrypt(2^15)` encrypted keystores, and SSRF-allowlisted 2-hop onion forwarding (`POST /v1/forward`).

## Security Implications

- Eliminates memory-safety bug classes across `src/` and `fuzz/fuzz_targets/` at compile time.
- Proves post-compromise self-healing (`ATK-14`), crossing-frame safety (`ATK-14b`), uniform wire lengths (`PAD-01`), hardware touch/UV verification (`ATK-16`), and SSRF blocking (`ATK-17`).
- Removes external runtime dependencies (single `~4 MB` binary with bundled SQLite WAL and `rustls`).

## Alternatives Considered

- **Staying in Python with CFFI bindings:** Faster initial iteration, but weaker memory zeroization guarantees, slower async long-poll relay scaling, and heavier distribution for MCP users.
- **Plain Noise XX without Double Ratchet:** Simpler handshake, but lacks post-compromise recovery after a transient symmetric state leak.

## Consequences

- Protocol changes require updating `docs/en/PROTOCOL_SPEC.md`, `docs/es/PROTOCOL_SPEC.md`, `src/redteam.rs`, and `tests/fuzz_protocol.rs` together.
- Minimum Supported Rust Version (MSRV) is pinned to `1.89` with `Cargo.lock` committed and audited under `cargo audit` (`0` advisories).
