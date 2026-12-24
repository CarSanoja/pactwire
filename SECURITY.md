# Security Policy

> [Leer en Español](docs/es/SECURITY.md)

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for cryptographic, protocol, or firewall bypass vulnerabilities.

- Use GitHub **Private Vulnerability Reporting** on `CarSanoja/pactwire` (Security → Advisories → Report a vulnerability).
- Include reproduction steps, exact affected commit/version, and minimal proof-of-concept payload.
- Initial acknowledgment target: within 48 hours; coordinated disclosure after fix verification.

## Security Guarantees & Cryptographic Scope

- **Audited primitives only:** All elliptic-curve and AEAD cryptography uses PyCA `cryptography` (`Ed25519`, `X25519`, `ChaCha20-Poly1305`, `HKDF-SHA256`, `Scrypt`). Zero custom elliptic-curve math.
- **No dynamic code execution:** Zero `eval()`, `exec()`, `pickle`, or `shell=True`.
- **Fail-closed protocol verification:** Wrong invite codes, active MITM bundles, bit-flips, AAD swaps, replays, reflections, out-of-order frames, undeclared outbound fields, and single-party forged receipts always fail closed.
- **Separate human operator key required:** `pactwire mcp` never loads `operator.key` or exposes a human signing tool. Keep `operator.key` isolated from agent processes (`0600` under a separate OS user/container).

## Supported Versions

| Version | Supported |
| --- | :---: |
| `0.1.x` | Yes |
