# Hoja de Ruta (Roadmap)

> [Read in English](../../ROADMAP.md)

- **`v0.1.0` (Etiquetada — Base de referencia Python):** Protocolo E2E `pactwire-v1`, relay ciego, firewall de 1 turno, recibos bilaterales Ed25519, servidor MCP y suite H1–H6.
- **`v0.2.0` (Actual — Binario Único SOTA en Rust):** Reescritura completa en Rust con `#![forbid(unsafe_code)]`, `zeroize` en RAM, ratchet `HKDF-SHA256` por trama (`ATK-13`), padding determinista en cubos potencia de 2 (`PAD-01`), flujo automático fuera de banda con `SignoffQueue` SQLite WAL + `pact_await_signoff`, firewall acumulativo multi-turno (`ATK-11`) + guardia de eco taint (`ATK-12`), fuzzer determinista de 550 casos, relay async `tokio`/`axum`, 5 packs auditados (`pactwire init`), runner LLM opcional (`pactwire agent`) y workbench `script-src 'self'`.
- **`v0.3.0` (Siguiente):** Firma por hardware (Passkey / WebAuthn / YubiKey FIDO2), perforación NAT directa (QUIC / WebRTC) con respaldo en relay ciego, relays federados multi-salto y publicación en Crates.io + Homebrew.
