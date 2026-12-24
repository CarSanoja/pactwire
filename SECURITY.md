# Security Policy

> [Leer en Español](docs/es/SECURITY.md)

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for cryptographic, protocol, or firewall bypass vulnerabilities.

- Use GitHub **Private Vulnerability Reporting** on `CarSanoja/pactwire` (Security → Advisories → Report a vulnerability).
- Include reproduction steps, exact affected commit/version, and minimal proof-of-concept payload.
- Initial acknowledgment target: within 48 hours; coordinated disclosure after fix verification.

## Security Guarantees & Cryptographic Scope

- **Memory safety & deterministic RAM zeroization:** Entire crate compiled with `#![forbid(unsafe_code)]`; secret key material wrapped in `Zeroizing<[u8; 32]>` (`zeroize`), wiping ephemeral and ratcheted keys deterministically on drop.
- **Audited RustCrypto & Dalek primitives only:** `x25519-dalek`, `ed25519-dalek`, `chacha20poly1305`, `hkdf`, `scrypt`, `sha2`, `subtle`. Zero custom elliptic-curve or AEAD math.
- **Per-frame forward secrecy & traffic padding:** Symmetric `HKDF-SHA256` chain ratchet advances only after MAC + padding + JSON verification; deterministic power-of-2 bucket padding (`512 / 2048 / 8192 / 32768 / 131072 B`) hides payload sizes from the blind relay.
- **ReDoS-immune multi-turn DLP:** Linear-time Thompson NFA/DFA `regex` engine with NFKC normalization, zero-width stripping, double-URL/Base64/hex/escape decoding, 32 KiB cumulative split-turn detection (`ATK-11`), and inbound peer-taint echo blocking (`ATK-12`).
- **Separate human operator key required:** `pactwire mcp` never loads `operator.key` or exposes a human signing tool. Keep `operator.key` isolated from agent processes (`0600` under a separate OS user/container).

## Supported Versions

| Version | Supported |
| --- | :---: |
| `0.2.x` (Rust single-binary SOTA) | Yes |
| `0.1.x` (Python reference baseline) | Security fixes only |
