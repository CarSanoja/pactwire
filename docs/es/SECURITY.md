# Política de Seguridad

> [Read in English](../../SECURITY.md)

No abras issues públicos para vulnerabilidades criptográficas, de protocolo o evasión del firewall. Usa **Private Vulnerability Reporting** en GitHub (`CarSanoja/pactwire`).

- **Seguridad de memoria y borrado determinista en RAM:** Todo el crate se compila con `#![forbid(unsafe_code)]` y borra material criptográfico en RAM al destruirse mediante `Zeroizing<[u8; 32]>` (`zeroize`).
- **Primitivas auditadas RustCrypto / Dalek exclusivamente:** `x25519-dalek`, `ed25519-dalek`, `chacha20poly1305`, `hkdf`, `scrypt`, `sha2`, `subtle`.
- **Ratchet por trama y padding de tráfico:** Ratchet simétrico `HKDF-SHA256` por mensaje + relleno determinista en cubos potencia de 2 (`512 / 2048 / 8192 / 32768 / 131072 B`).
- **Aislamiento de clave humana:** `pactwire mcp` jamás carga `operator.key` ni expone herramientas de firma. Mantén `operator.key` aislado en otro usuario OS o contenedor.
