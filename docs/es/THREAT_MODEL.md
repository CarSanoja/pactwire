# Modelo de Amenazas y Análisis Adversario (`pactwire-v2`)

> [Read in English](../en/THREAT_MODEL.md)

- **Relay ciego curioso (H1 y H7):** Jamás ve códigos, identidades ni texto claro (`0` fugas); el padding en cubos potencia de 2 (`512 / 2048 / 8192 / 32768 / 131072 B`) oculta la longitud exacta del payload (`PAD-01`).
- **Relay malicioso / MITM activo (H2):** Slots de handshake write-once (`409`), AEAD + firmas Ed25519, nonces direccionales monotónicos, AAD completo y avance atómico del ratchet (`5/5` rechazados + 300 mutaciones de fuzzer).
- **Compromiso de claves en RAM o post-sesión (H3 y H7):** `#![forbid(unsafe_code)]`, borrado determinista `zeroize`, claves efímeras `X25519` destruidas (`FS-01`) y ratchet `HKDF-SHA256` por trama que impide descifrar tramas pasadas con una clave futura (`ATK-13`).
- **Agente remoto inyectando prompts (H4):** Entrada marcada `UNTRUSTED_REMOTE_PEER`; `DisclosureFirewall` con regex NFA/DFA lineal sin ReDoS, de-ofuscación multicapa (NFKC, zero-width, doble URL, `\uXXXX`, Base64, hex, invertido), **ventana acumulativa multi-turno de 32 KiB** contra exfiltración partida en varios turnos (`ATK-11`) y **guardia de eco taint del par** contra IBANs/URLs inyectados (`ATK-12`) (`6/6` bloqueados antes de cifrar + 150 casos de fuzzer).
- **Falsificación de recibos o autofirma del agente (H5):** `pactwire mcp` nunca carga `operator.key` ni expone herramientas de firma; `SignoffQueue` SQLite WAL aísla la firma en `pactwire sign`; `verify_receipt()` exige separación de 4 claves y rechaza alteraciones de 1 bit offline (`3/3` rechazados + 50 casos de fuzzer).

## Límites Honestos (Fuera de Alcance)

- Un agente con shell en el mismo usuario OS que posee `operator.key` puede leer dicho archivo (aísla `operator.key` en otro usuario o contenedor; soporte Passkey/YubiKey planeado en `v0.3.0`).
- El relay aún observa timestamps, nivel de cubo e IP de origen (relays multi-salto planeados en `v0.3.0`).
- Persuasión semántica dentro de los límites permitidos por el contrato (mitigada por la revisión y firma humana Ed25519 final).
