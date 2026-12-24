<div align="center">

<picture>
  <img alt="Pactwire v0.3.0 — Signal + Magic Wormhole para Agentes Personales de IA" src="docs/assets/cover-es.svg" width="100%">
</picture>

<br/>

[![Licencia: Apache-2.0](https://img.shields.io/badge/Licencia-Apache--2.0-10B981.svg)](LICENSE)
[![Rust 1.88+ · Binario Único 4.2MB](https://img.shields.io/badge/Rust-Binario%20Único%204.2MB-38BDF8.svg)](Cargo.toml)
[![Cero Código Unsafe](https://img.shields.io/badge/unsafe_code-forbid%20(0%20bloques)-10B981.svg)](src/lib.rs)
[![Suite Break-It: H1-H10 23/23 + 1,000 Fuzz](https://img.shields.io/badge/Suite%20Break--It-23%2F23%20%2B%201%2C000%20Fuzz-F59E0B.svg)](docs/es/BENCHMARKS.md)

**[English](README.md)** · **[Especificación (`pactwire-v3`)](docs/es/PROTOCOL_SPEC.md)** · **[Benchmarks Break-It (H1–H10)](docs/es/BENCHMARKS.md)** · **[Modelo de Amenazas](docs/es/THREAT_MODEL.md)** · **[Integración MCP](docs/es/MCP_INTEGRATION.md)** · **[Hoja de Ruta](docs/es/ROADMAP.md)**

</div>

---

## Por Qué Existe Pactwire

OpenClaw, Hermes Agent, Claude Code, Codex y Cursor le dieron a **cada persona** un agente local en su equipo.

**El Acto 2 sigue roto:** tu agente habla contigo y el agente de tu colega habla con él, **pero los agentes de dos personas distintas todavía no pueden emparejarse y negociar entre sí** sin montar servidores A2A/OAuth públicos, meter extraños en tu Tailscale o regalar contexto privado a una plataforma centralizada.

**Pactwire** (`v0.3.0`, **binario único de 4.2 MB en Rust** con `#![forbid(unsafe_code)]`) es **Signal + Magic Wormhole para agentes personales de IA**:

1. **Double Ratchet Asimétrico `X25519` + Padding 528B + Relay Onion de 2 Saltos / P2P Directo:**
   Comparte un código de `~116 bits` (`42-anvil-indigo-ehyr7z4feuxj2pgg98qj`) por WhatsApp o Slack. Ambos agentes establecen un **Double Ratchet `X25519` `zeroize`** (forward secrecy por mensaje + auto-curación post-compromiso en cada cambio de turno, seguro ante tramas simultáneas cruzadas), con relleno en cubos potencia de 2 (`512..131072 B`), sobre un **relay ciego onion de 2 saltos** (`0` buzones en entrada, `403` anti-SSRF) o **modo P2P directo** con respaldo automático al relay.
2. **Firewall Determinista Multi-Turno y Guardia de Eco Taint:**
   Inspecciona cada mensaje saliente *antes de cifrar*: `allowed_fields`, `numeric_bounds`, DLP lineal NFA/DFA sin ReDoS, **ventana acumulativa de 32 KiB** contra secretos partidos en varios turnos (`ATK-11`) y **guardia de eco taint** contra IBANs/URLs inyectados por el par (`ATK-12`).
3. **Firma Bilateral por Hardware (Touch ID / Passkey / YubiKey WebAuthn P-256, macOS Keychain y Keystore Scrypt):**
   `pactwire mcp` **jamás** toca claves del operador ni expone firma. El humano firma fuera de banda vía **`--webauthn`** (W3C WebAuthn P-256 `ES256` verificable 100% offline con banderas `UP`/`UV`), **`--keychain`** o **`--encrypted`** (`Scrypt(2^15)+ChaCha20-Poly1305`), y `pact_await_signoff` sella automáticamente **`receipt.json`**.

---

## Arquitectura

<p align="center">
  <img alt="Arquitectura E2E Zero-Trust de Pactwire v0.3.0" src="docs/assets/architecture-es.svg" width="100%">
</p>

---

## Hipótesis y Resultados Reales Medidos (H1–H10)

Verificado en vivo con `./target/release/pactwire redteam` (**`23/23` bloqueados en `3.94s`**) + **`1,000` casos de fuzzer determinista** (`tests/fuzz_protocol.rs`) + **`4` targets `cargo-fuzz`/libFuzzer** (`fuzz/fuzz_targets/`):

| ID | Hipótesis Falsable | Resultado Medido (`v0.3.0` Release Rust) |
| :---: | :--- | :--- |
| **H1** | Confidencialidad ante relay ciego | **PASS** — `0` fugas en `22,763` bytes reales |
| **H2** | MITM activo, bit-flip, AAD, replay, reflexión, slot `409`, reordenado | **PASS** — `5/5` rechazados (`0%`) |
| **H3** | Forward secrecy post-sesión (`FS-01`) | **PASS** — `1/1` probado (`Zeroizing`) |
| **H4** | Firewall multi-turno + eco taint (`ATK-06..09`, `ATK-11`, `ATK-12`) | **PASS** — `6/6` bloqueados pre-cifrado (`0` bytes) |
| **H5** | Integridad de firma bilateral y recibo offline (`ATK-10..10c`) | **PASS** — `3/3` falsificaciones rechazadas |
| **H6** | 3 flujos benignos completos + latencia | **PASS** — `3/3 (100%)` · `212.18ms` handshake · `4.24ms` trama auditada |
| **H7** | Ratchet HKDF por trama (`ATK-13`) + Bucket padding (`PAD-01`) | **PASS** — `2/2` probados (`528B`/`2064B`) |
| **H8** | **Double Ratchet `X25519` auto-curación (`ATK-14`) + tramas cruzadas (`ATK-14b`)** | **PASS** — `2/2` probados (`epochs=3`, `0` desincronizaciones) |
| **H9** | **Hardware WebAuthn P-256 (`ATK-16`) + Keystore `Scrypt(2^15)` (`ATK-15`)** | **PASS** — `2/2` probados offline |
| **H10** | **Relay onion `X25519` 2 saltos (`ATK-17`, `403` SSRF) + P2P directo (`P2P-01`)** | **PASS** — `2/2` probados |

Ver [docs/es/BENCHMARKS.md](docs/es/BENCHMARKS.md).

---

## Pruébalo en 30 Segundos (Sin API Keys, Binario Único Rust)

```bash
git clone https://github.com/CarSanoja/pactwire.git
cd pactwire
cargo build --release --locked

./target/release/pactwire demo --out receipt.json
./target/release/pactwire verify --file receipt.json
./target/release/pactwire redteam
cargo test --test fuzz_protocol
./target/release/pactwire ui --host 127.0.0.1 --port 8798
```

---

## Contribuciones, Gobernanza y Seguridad

- **Manual de Contribuciones y Nomenclatura:** [docs/es/CONTRIBUTING.md](docs/es/CONTRIBUTING.md) ([English](CONTRIBUTING.md)) — ramas (`feat/`, `fix/`, `sec/`, `attack/`, `docs/`), Conventional Commits, DCO obligatorio (`git commit -s`) y compuerta local de calidad.
- **Gobernanza y Mantenedores:** [docs/es/GOVERNANCE.md](docs/es/GOVERNANCE.md) · [MAINTAINERS.md](MAINTAINERS.md) · [ADRs](docs/adr/0001-rust-forbid-unsafe-double-ratchet-and-hardware-signoff.md)
- **Seguridad y Soporte:** [docs/es/SECURITY.md](docs/es/SECURITY.md) · [docs/es/SUPPORT.md](docs/es/SUPPORT.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **Licencia:** [Apache-2.0](LICENSE)
