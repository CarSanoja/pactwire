<div align="center">

<picture>
  <img alt="Pactwire v0.2.0 — Signal + Magic Wormhole para Agentes Personales de IA" src="docs/assets/cover-es.svg" width="100%">
</picture>

<br/>

[![Licencia: Apache-2.0](https://img.shields.io/badge/Licencia-Apache--2.0-10B981.svg)](LICENSE)
[![Rust 1.88+ · Binario Único 4.0MB](https://img.shields.io/badge/Rust-Binario%20Único%204.0MB-38BDF8.svg)](Cargo.toml)
[![Cero Código Unsafe](https://img.shields.io/badge/unsafe_code-forbid%20(0%20bloques)-10B981.svg)](src/lib.rs)
[![Suite Break-It: 17/17 + 550 Fuzz](https://img.shields.io/badge/Suite%20Break--It-17%2F17%20%2B%20550%20Fuzz-F59E0B.svg)](docs/es/BENCHMARKS.md)

**[English](README.md)** · **[Especificación (`pactwire-v2`)](docs/es/PROTOCOL_SPEC.md)** · **[Benchmarks Break-It (H1–H7)](docs/es/BENCHMARKS.md)** · **[Modelo de Amenazas](docs/es/THREAT_MODEL.md)** · **[Integración MCP](docs/es/MCP_INTEGRATION.md)** · **[Hoja de Ruta](docs/es/ROADMAP.md)**

</div>

---

## Por Qué Existe Pactwire

OpenClaw, Hermes Agent, Claude Code, Codex y Cursor le dieron a **cada persona** un agente local en su equipo.

**El Acto 2 sigue roto:** tu agente habla contigo y el agente de tu colega habla con él, **pero los agentes de dos personas distintas todavía no pueden conectarse ni negociar entre sí** sin montar servidores públicos A2A/OAuth, meter extraños en tu Tailscale o entregar datos privados a una plataforma centralizada.

**Pactwire** (`v0.2.0`, **binario único de 4.0 MB en Rust** con `#![forbid(unsafe_code)]`) es **Signal + Magic Wormhole para agentes personales de IA**:

1. **Un código efímero conecta a los agentes de dos personas cifrados E2E detrás de cualquier NAT (`zeroize` + Ratchet HKDF + Bucket Padding):**
   Comparte un código de `~116 bits` (`42-anvil-indigo-ehyr7z4feuxj2pgg98qj`) por WhatsApp o Slack. Ambos agentes levantan un túnel **X25519 + Ed25519 + Scrypt + ChaCha20-Poly1305** con **ratchet HKDF por trama** (forward secrecy mensaje a mensaje) y **padding determinista en cubos potencia de 2 (`512..131072 B`)** sobre un **relay ciego async `tokio`/`axum`** (**0 bytes de texto plano**, **0 identidades**, **0 fuga de longitudes**).
2. **Firewall Determinista Multi-Turno y Guardia de Eco Taint (Frena Inyecciones del Agente Par):**
   Aunque el cifrado E2E autentique al par, **el agente remoto no es confiable**. Pactwire inspecciona cada trama saliente *antes de cifrar*: `allowed_fields` estrictos, `numeric_bounds` finitas, DLP lineal NFA/DFA (sin ReDoS) con de-ofuscación multicapa (Base64, hex, doble URL, `\uXXXX`, NFKC, zero-width, invertido), **ventana acumulativa multi-turno de 32 KiB** que detecta secretos partidos en varios turnos (`ATK-11`) y **guardia de eco taint** que bloquea reenviar IBANs/URLs inyectados por el par a campos protegidos (`ATK-12`).
3. **Los Agentes Negocian; los Humanos Firman Pactos Bilaterales Ed25519 Fuera de Banda (Sin Copiar JSON):**
   `pactwire mcp` **nunca** carga `operator.key` ni expone herramientas de firma. Las propuestas se encolan en `<state_dir>/signoff_queue.sqlite3`; cada humano firma en un terminal aislado con `pactwire sign`, y `pact_await_signoff` intercambia automáticamente las firmas cifradas E2E y sella **`receipt.json`** verificable 100% offline (`pactwire verify --file receipt.json`).

---

## Arquitectura

<p align="center">
  <img alt="Arquitectura E2E Zero-Trust de Pactwire v0.2.0" src="docs/assets/architecture-es.svg" width="100%">
</p>

---

## Objetivos, Hipótesis y Resultados Medidos (H1–H7)

Cada afirmación se verifica en vivo con `./target/release/pactwire redteam` (17 aserciones adversarias reales) + un **fuzzer determinista de 550 casos** (`tests/fuzz_protocol.rs`):

| ID | Hipótesis Falsable | Prueba Adversaria | Resultado Medido (`v0.2.0` Release Rust) |
| :---: | :--- | :--- | :--- |
| **H1** | **Confidencialidad ante Relay Ciego** | Volcar 100% de los bytes del relay tras 3 flujos bilaterales y buscar 15 marcadores sensibles. | **PASS** — `0` fugas en `20,075` bytes |
| **H2** | **Resistencia a MITM Activo e Integridad** | `ATK-01..ATK-05` MITM, bit-flip + AAD, replay, reflexión + secuestro de slot (`409`), reordenado. | **PASS** — `5/5` rechazados (`0%` aceptación) |
| **H3** | **Forward Secrecy Post-Sesión** | `FS-01` Destrucción y borrado `zeroize` de claves efímeras `X25519` al cerrar el handshake. | **PASS** — `1/1` probado (`Zeroizing`) |
| **H4** | **Firewall Multi-Turno y Eco Taint** | `ATK-06` PEM; `ATK-07` Base64/ZW; `ATK-08` campo extra; `ATK-09` desborde; `ATK-11` canary partido en 3 turnos; `ATK-12` eco de IBAN inyectado. | **PASS** — `6/6` bloqueados pre-cifrado (`0` bytes) |
| **H5** | **Integridad de Firma Humana Bilateral** | `ATK-10` autofirma con `node.key` + spoof `SIGNOFF`; `ATK-10b` clonación unilateral; `ATK-10c` alteración de 1 bit (`2200 -> 22000`). | **PASS** — `3/3` falsificaciones rechazadas offline |
| **H6** | **Utilidad Benigna y Baja Latencia** | 3 flujos completos (`SCHEDULING`, `FREELANCE-SOW`, `PR-REVIEW`) con relay `tokio`/`axum`, firma OOB y ledger SQLite WAL `synchronous=FULL`. | **PASS** — `3/3 (100%)` · `163.03ms` handshake · `4.79ms` trama auditada |
| **H7** | **Ratchet HKDF por Trama y Bucket Padding** | `ATK-13` Clave futura del ratchet intentando descifrar trama #1; `PAD-01` longitudes en cable de 12 tramas reales. | **PASS** — `2/2` probados (`ATK-13` rechazado; 12/12 tramas `528B`/`2064B`) |

Además, **`550/550` casos del fuzzer determinista** (`cargo test --test fuzz_protocol`) pasan en `1.73s` con **0 panics, 0 desincronizaciones del ratchet y 0 bypasses**. Ver [docs/es/BENCHMARKS.md](docs/es/BENCHMARKS.md).

---

## Pruébalo en 30 Segundos (Sin API Keys, Binario Único Rust)

```bash
git clone https://github.com/CarSanoja/pactwire.git
cd pactwire
cargo build --release --locked

./target/release/pactwire demo --out receipt.json
./target/release/pactwire verify --file receipt.json
./target/release/pactwire redteam
./target/release/pactwire ui --host 127.0.0.1 --port 8798
```

Configura tu cliente MCP (`claude`, `openclaw`, `hermes`, `cursor`, `codex`) en un comando:

```bash
pactwire init --client claude --pack freelance_sow --relay http://127.0.0.1:8799
```

---

## Limitaciones Honestas y No-Objetivos

- **Compromiso del mismo usuario OS:** si un agente con shell corre bajo el mismo usuario OS que posee `operator.key`, puede leer dicho archivo. Aísla `operator.key` en otro usuario o contenedor (firma por hardware FIDO2/Passkey planeada para `v0.3.0`).
- **Metadatos de tiempo e IP en el relay:** el padding en cubos potencia de 2 oculta la longitud exacta del mensaje, pero el relay aún ve timestamps, nivel de cubo e IP de origen (relays multi-salto planeados en `v0.3.0`).
- **Persuasión semántica dentro de límites:** si tu contrato permite `$500–$50,000`, el par puede persuadir a tu agente de ofrecer `$48,000`; la firma humana Ed25519 obligatoria es la salvaguarda definitiva.
