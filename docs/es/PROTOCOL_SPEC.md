# Especificación del Protocolo Pactwire (`pactwire-v3`)

> [Read in English](../en/PROTOCOL_SPEC.md)

## 1. Primitivas Criptográficas (RustCrypto & Dalek · `#![forbid(unsafe_code)]`)

- **Higiene de memoria (`zeroize`):** Todo secreto en RAM se envuelve en `Zeroizing<[u8; 32]>` y se borra deterministamente al destruirse.
- **Double Ratchet Asimétrico `X25519` Dual-Direccional (H8):** En cada cambio de turno se genera un nuevo par `X25519` mezclado en la clave raíz direccional (`KDF_RK`) con ventana de gracia de 1 clave para tramas simultáneas cruzadas y rollback atómico ante paquetes falsos. Comprometer todo el estado simétrico en el Turno 1 se auto-cura tras un intercambio DH (`ATK-14`).
- **Ratchet por Trama `HKDF-SHA256` + Bucket Padding (H7):** Forward secrecy mensaje a mensaje (`ATK-13`) y cubos potencia de 2 `[512, 2048, 8192, 32768, 131072]` B (`528 B` / `2064 B` en el cable, `PAD-01`).
- **Enrutamiento Onion `X25519` de 2 Saltos y P2P Directo (H10):** `POST /v1/forward` sella cada petición con X25519 efímero al relay de entrada (`0` buzones/tramas en disco/RAM, lista blanca `--allow-forward` anti-SSRF `403`), más modo P2P directo (`--direct-bind` / `--direct-url`) con respaldo automático al relay ciego.
- **Firma Humana por Hardware y Keystore Cifrado (H5 y H9):** Soporta `ed25519` (keystore cifrado `Scrypt(2^15)+ChaCha20-Poly1305` o macOS Keychain `--keychain`) y **W3C WebAuthn / Touch ID / Passkey / YubiKey P-256 (`webauthn-es256`)** verificable 100% offline (`rpIdHash`, banderas `UP`/`UV`, `challenge` y `ECDSA-P256-SHA256`).
