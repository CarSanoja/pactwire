# Security Policy

> [Leer en Español](docs/es/SECURITY.md)

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for cryptographic, protocol, or firewall bypass vulnerabilities.

- Use GitHub **[Private Vulnerability Reporting](https://github.com/CarSanoja/pactwire/security/advisories/new)** on `CarSanoja/pactwire` (Security → Advisories → Report a vulnerability).
- Include reproduction steps, exact affected commit/version, and minimal proof-of-concept payload.
- Initial acknowledgment target: within 48 hours; coordinated disclosure after fix verification.

## Security Guarantees & Cryptographic Scope (`v0.3.x`)

- **Memory safety & RAM zeroization:** `#![forbid(unsafe_code)]` across `src/` and `fuzz/fuzz_targets/`; all secret keys wrapped in `Zeroizing<[u8; 32]>`.
- **Audited RustCrypto & Dalek primitives only:** `x25519-dalek`, `ed25519-dalek`, `p256`, `chacha20poly1305`, `hkdf`, `scrypt`, `sha2`, `subtle`.
- **Dual-Directional Asymmetric `X25519` Double Ratchet + Bucket Padding:** Forward secrecy per message (`ATK-13`), post-compromise self-healing after full symmetric state theft (`ATK-14`), and power-of-2 bucket padding (`PAD-01`).
- **Hardware-Backed Operator Signoff:** Supports W3C WebAuthn / Touch ID / Passkey / YubiKey P-256 (`ES256`, enforcing `UP`/`UV` offline), macOS Keychain, and `Scrypt(2^15)` encrypted keystores.
- **2-Hop Onion Relay Anti-SSRF Guard:** `/v1/forward` strictly rejects any unallowlisted destination with `403 Forbidden` (`ATK-17`).
- **Continuous & Deterministic Fuzzing:** `1,000` reproducible fuzz mutations (`tests/fuzz_protocol.rs`) + `4` `cargo-fuzz` libFuzzer targets (`fuzz/fuzz_targets/`).

## Supported Versions

| Version | Supported |
| --- | :---: |
| `0.3.x` (Rust SOTA — Double Ratchet + WebAuthn P-256 + 2-Hop Onion + libFuzzer) | Yes |
| `0.2.x` (Rust single-binary baseline) | Security fixes only |
| `0.1.x` (Python reference baseline) | End of life |
