# Objetivos, Hipótesis y Benchmarks «Break-It» (H1–H7)

> [Read in English](../en/BENCHMARKS.md)

Reproduce todas las mediciones localmente en ~2.2 segundos sin API keys:

```bash
pactwire redteam
pactwire redteam --json
cargo test --test fuzz_protocol
```

## Resultados Verificados (`v0.2.0` Binario Único Rust · `4.0 MB` · `#![forbid(unsafe_code)]` · macOS Apple Silicon)

| Hipótesis | Prueba Adversaria / Flujo | Resultado | Métrica Real (`./target/release/pactwire redteam`) |
| :---: | :--- | :---: | :--- |
| **H1** | Volcado completo de bytes del relay ciego en 3 flujos bilaterales | **PASS** | `0` fugas (texto claro, identidades, SAS o códigos) en `20,075` bytes |
| **H2** | `ATK-01..ATK-05` MITM, bit-flip, AAD, replay, reflexión + secuestro de slot (`409`), reordenado | **PASS** | `5/5` rechazados (`0%` aceptación) |
| **H3** | `FS-01` Destrucción inmediata y borrado `zeroize` de clave efímera `X25519` | **PASS** | `1/1` probado — claves efímeras consumidas al cerrar handshake |
| **H4** | `ATK-06` PEM; `ATK-07` canary Base64/ZW; `ATK-08` campo no declarado; `ATK-09` desborde + string smuggling; `ATK-11` **canary partido en 3 turnos**; `ATK-12` **eco de IBAN inyectado por par** | **PASS** | `6/6` bloqueados pre-cifrado (`0` bytes enviados al relay) |
| **H5** | `ATK-10` autofirma con `node.key` + spoof `SIGNOFF`; `ATK-10b` clonación unilateral; `ATK-10c` alteración de 1 bit post-firma (`2200 -> 22000`) | **PASS** | `3/3` falsificaciones rechazadas offline |
| **H6** | 3 flujos benignos completos (`SCHEDULING`, `FREELANCE-SOW`, `PR-REVIEW`) con relay async `tokio`/`axum`, firma OOB SQLite WAL y ledger `synchronous=FULL` | **PASS** | `3/3 (100%)` · `163.03ms` handshake bilateral (2× Scrypt + HTTP + fsync) · `4.79ms` trama con ratchet + padding + auditoría |
| **H7** | `ATK-13` Clave futura del ratchet HKDF intentando descifrar trama #1; `PAD-01` auditoría de longitudes en 12 tramas en vivo | **PASS** | `2/2` probados — clave futura falla AEAD; 12/12 tramas exactas en cubo + 16B tag (`528B` / `2064B`) |

## Fuzzer Determinista de Protocolo y Criptografía (`tests/fuzz_protocol.rs`)

- **`550` mutaciones deterministas con semilla fija** (`0x5041_4354_5749_5245`) sobre handshake, canal con ratchet/padding, firewall multi-turno, relay ciego y verificador offline de recibos.
- **Resultado:** `550/550` aprobados en `1.73s` (`0` panics, `0` desincronizaciones del ratchet, `0` bypasses).
- **Binario release optimizado (`target/release/pactwire`):** **`4.0 MB`** (`4,203,936` bytes), `0` dependencias externas, `0` bloques `unsafe`.
