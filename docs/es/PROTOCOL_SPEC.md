# Especificación del Protocolo Pactwire (`pactwire-v2`)

> [Read in English](../en/PROTOCOL_SPEC.md)

## 1. Primitivas Criptográficas (RustCrypto & Dalek · `#![forbid(unsafe_code)]`)

- **Higiene de memoria (`zeroize`):** Todo material secreto se envuelve en `Zeroizing<[u8; 32]>` y se sobrescribe deterministamente en RAM al destruirse.
- **Identidad de nodo y firma bilateral humana (`ed25519-dalek`):** Claves `Ed25519` estrictamente separadas (`node.key` vs `operator.key`, separación de 4 claves verificada offline).
- **Intercambio efímero (`x25519-dalek`):** Forward secrecy por sesión; la clave privada efímera se consume (`take()`) y se borra inmediatamente tras derivar el canal.
- **Estiramiento del código de invitación (`scrypt`):** `Scrypt(log_n=14, r=8, p=1)` sobre un código de `~116` bits de entropía CSPRNG.
- **Ratchet por trama (`hkdf` + `sha2`):** Cada trama deriva `(frame_key_i, next_chain_key) = HKDF-SHA256(chain_key, salt=transcript_hash, info="pactwire-v2|ratchet|<dir>|<seq>")` — comprometer una clave futura no puede descifrar tramas pasadas (**H7 / `ATK-13`**). El receptor solo avanza el ratchet tras validar MAC, padding y JSON.
- **Padding determinista en cubos potencia de 2:** Todo JSON se rellena a `[512, 2048, 8192, 32768, 131072]` bytes antes de cifrar con `ChaCha20-Poly1305` — mensajes de 22 B y 400 B ocupan exactamente **`528 B`** en el cable (**H7 / `PAD-01`**).

## 2. Recibo Bilateral Fuera de Banda Verificable Offline

1. El agente guarda la propuesta en `<state_dir>/signoff_queue.sqlite3` (SQLite WAL) sin tocar jamás `operator.key`.
2. Cada humano firma `"pactwire-v2|signoff|<pact_sha256>|<role>"` desde otro terminal/usuario con `pactwire sign --state-dir <dir> --pact-id <id> --operator-key <ruta>`.
3. La sesión MCP o CLI (`pact_await_signoff`) recoge la firma automáticamente, la intercambia cifrada E2E, verifica la separación de 4 claves y sella `receipt.json`, verificable 100% offline con `pactwire verify --file receipt.json`.
