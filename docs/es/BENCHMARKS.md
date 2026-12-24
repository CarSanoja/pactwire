# Objetivos, Hipótesis y Benchmarks «Break-It» (H1–H10)

> [Read in English](../en/BENCHMARKS.md)

Reproduce todas las mediciones localmente en ~3.9 segundos sin API keys:

```bash
pactwire redteam
pactwire redteam --json
cargo test --test fuzz_protocol
```

## Resultados Verificados (`v0.3.0` Binario Único Rust · `4.2 MB` · `#![forbid(unsafe_code)]` · macOS Apple Silicon)

| Hipótesis | Prueba Adversaria / Flujo | Resultado | Métrica Real (`./target/release/pactwire redteam`) |
| :---: | :--- | :---: | :--- |
| **H1** | Volcado completo de bytes del relay ciego en 3 flujos bilaterales | **PASS** | `0` fugas en `22,763` bytes reales en el cable |
| **H2** | `ATK-01..ATK-05` MITM, bit-flip + AAD, replay, reflexión + secuestro slot (`409`), reordenado | **PASS** | `5/5` rechazados (`0%` aceptación) |
| **H3** | `FS-01` Destrucción inmediata y `zeroize` de clave efímera `X25519` | **PASS** | `1/1` probado |
| **H4** | `ATK-06..ATK-09`, `ATK-11` canary partido en 3 turnos, `ATK-12` eco de IBAN inyectado | **PASS** | `6/6` bloqueados pre-cifrado (`0` bytes al relay) |
| **H5** | `ATK-10` autofirma con `node.key` + spoof `SIGNOFF`, clonación unilateral, alteración de 1 bit | **PASS** | `3/3` falsificaciones rechazadas offline |
| **H6** | 3 flujos completos (`SCHEDULING`, `FREELANCE-SOW`, `PR-REVIEW`) con relay `tokio`/`axum`, firma OOB y ledger `synchronous=FULL` | **PASS** | `3/3 (100%)` · `212.18ms` handshake · `4.24ms` trama Double Ratchet + padding + auditoría |
| **H7** | `ATK-13` Clave futura HKDF sobre trama #1 + `PAD-01` longitudes de 12 tramas en vivo | **PASS** | `2/2` probados (12/12 tramas exactas `528B`/`2064B`) |
| **H8** | `ATK-14` Robo total del estado simétrico en Turno 1 -> auto-curación X25519 en Turno 3 + `ATK-14b` tramas simultáneas cruzadas | **PASS** | `2/2` probados (`epochs=3`, `0` desincronizaciones) |
| **H9** | `ATK-15` Keystore `Scrypt(2^15)` ante frase errónea + `ATK-16` recibo híbrido WebAuthn P-256 (`ES256`) offline (`UP=0`, `rpId` y bit-flip rechazados) | **PASS** | `2/2` probados |
| **H10** | `ATK-17` Relay onion `X25519` de 2 saltos (`0` buzones en entrada + `403` SSRF IMDS) + `P2P-01` transporte P2P directo con respaldo automático | **PASS** | `2/2` probados |

- **Fuzzer determinista (`tests/fuzz_protocol.rs`):** **`1,000/1,000` mutaciones** en `4.62 s` (`0` panics, `0` desincronizaciones, `0` bypasses) + **`4` targets `cargo-fuzz`/libFuzzer** (`fuzz/fuzz_targets/`).
- **Binario release (`target/release/pactwire`):** **`4.2 MB`** (`4,388,752` bytes), `0` bloques `unsafe`, `0` dependencias externas.
