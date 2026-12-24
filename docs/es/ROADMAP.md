# Hoja de Ruta (Roadmap)

> [Read in English](../../ROADMAP.md)

- **`v0.1.0` (Etiquetada):** Base de referencia Python (`pactwire-v1`), relay ciego, firewall 1 turno, recibos Ed25519, MCP y suite H1–H6.
- **`v0.2.0` (Etiquetada):** Reescritura a binario único Rust `#![forbid(unsafe_code)]`, `zeroize`, ratchet HKDF, padding 528B, DLP multi-turno (`ATK-11`), guardia eco taint (`ATK-12`), firma OOB automática (`SignoffQueue`) y relay `tokio`/`axum`.
- **`v0.3.0` (Actual):** Double Ratchet asimétrico `X25519` con auto-curación (**H8**), keystore cifrado `Scrypt(2^15)` + macOS Keychain + firma hardware W3C WebAuthn P-256 / Touch ID / Passkey / YubiKey (**H9**), enrutamiento onion `X25519` de 2 saltos anti-SSRF + modo P2P directo con respaldo automático (**H10**), fuzzer de `1,000` casos y `4` targets `cargo-fuzz`/libFuzzer.
- **`v0.4.0` (Siguiente):** Publicación en Crates.io + Homebrew, perforación NAT UDP/QUIC ICE/STUN para WAN y handshake híbrido post-cuántico (`ML-KEM-768` + `X25519`).
