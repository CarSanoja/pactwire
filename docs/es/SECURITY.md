# Política de Seguridad

> [Read in English](../../SECURITY.md)

No abras issues públicos para vulnerabilidades criptográficas, de protocolo o bypass del firewall. Usa **[Private Vulnerability Reporting](https://github.com/CarSanoja/pactwire/security/advisories/new)** en GitHub (`CarSanoja/pactwire`).

- `#![forbid(unsafe_code)]` en todo `src/` y `fuzz/fuzz_targets/` + `Zeroizing<[u8; 32]>` en RAM.
- Primitivas auditadas RustCrypto/Dalek (`x25519-dalek`, `ed25519-dalek`, `p256`, `chacha20poly1305`, `hkdf`, `scrypt`, `sha2`, `subtle`).
- Double Ratchet asimétrico `X25519`, padding de cubos potencia de 2, firma por hardware WebAuthn P-256 (`--webauthn`), macOS Keychain (`--keychain`), keystore cifrado `Scrypt(2^15)` (`--encrypted`) y enrutamiento onion de 2 saltos con guardia anti-SSRF (`403`).
- Fuzzer determinista de `1,000` casos + `4` targets `cargo-fuzz`/libFuzzer.
