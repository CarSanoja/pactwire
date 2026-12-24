# Especificación del Protocolo Pactwire (`pactwire-v1`)

> [Read in English](../en/PROTOCOL_SPEC.md)

## 1. Primitivas Criptográficas (Exclusivamente PyCA `cryptography`)

- **Identidad de nodo y firma bilateral humana:** `Ed25519` con claves estrictamente separadas (`node.key` vs `operator.key`).
- **Intercambio efímero (Forward Secrecy):** `X25519` destruyendo la clave privada efímera inmediatamente tras derivar las claves de sesión.
- **Estiramiento del código de invitación:** `Scrypt(n=2^14, r=8, p=1)` sobre un código de `>= 116` bits de entropía CSPRNG.
- **Derivación de buzón y claves:** `HKDF-SHA256` produce `mailbox_id` opaco (16 bytes), claves direccionales (`K_init_to_resp`, `K_resp_to_init`) y frase SAS de 4 palabras.
- **Cifrado autenticado:** `ChaCha20-Poly1305` con nonces monotónicos direccionales (`uint32(dir) || uint64(seq)`) y AAD completo (`protocol|session_id|dir|seq|frame_type`).

## 2. Recibo Bilateral Verificable Offline

Cada humano firma `"pactwire-v1|signoff|<pact_sha256>|<role>"` con su propia `operator.key` Ed25519 (distinta de `node.key` y distinta de la clave del par). `pactwire verify --file receipt.json` verifica ambas firmas y hashes sin red ni claves privadas.
