# Modelo de Amenazas y Análisis Adversario (`pactwire-v3`)

> [Read in English](../en/THREAT_MODEL.md)

- **Relay ciego y correlación de metadatos (H1, H7, H10):** `mailbox_id` opaco, relleno en cubos potencia de 2 (`528B`/`2064B`), **enrutamiento onion `X25519` de 2 saltos** (el relay de entrada ve `0` buzones y el de salida no ve tu IP) o **modo P2P directo** con respaldo automático al relay.
- **MITM activo y abuso SSRF (H2, H10):** Slots write-once (`409`), AAD incluyendo claves `dh_pub_hex`, rollback atómico del Double Ratchet y lista blanca estricta `--allow-forward` (`403` ante `169.254.169.254`).
- **Compromiso de RAM durante o tras la sesión (H3, H7, H8):** `#![forbid(unsafe_code)]`, `zeroize`, destrucción efímera (`FS-01`), ratchet por trama (`ATK-13`) y **Double Ratchet asimétrico `X25519`** con auto-curación tras robo total del estado simétrico (`ATK-14`).
- **Inyección de prompts del par remoto (H4):** `UNTRUSTED_REMOTE_PEER`, regex NFA/DFA lineal sin ReDoS, ventana acumulativa multi-turno de `32 KiB` (`ATK-11`) y guardia de eco taint (`ATK-12`).
- **Robo de `operator.key` por agente en el mismo usuario OS (H5, H9):** Mitigado mediante **keystore cifrado `Scrypt(2^15)` (`--encrypted`)**, **macOS Keychain (`--keychain`)** o **firma por hardware WebAuthn P-256 / Touch ID / Passkey / YubiKey (`--webauthn`)** verificada offline (`UP`/`UV`).

## Fronteras Honestas

- Un adversario global vigilando simultáneamente entrada y salida de un túnel de 2 saltos aún puede correlacionar tiempos de paquetes.
- La persuasión semántica dentro de los límites permitidos del contrato se mitiga con la revisión y firma humana bilateral final.
