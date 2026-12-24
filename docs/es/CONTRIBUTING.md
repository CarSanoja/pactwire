# Manual de Contribuciones

> [Read Contributor Manual in English](../../CONTRIBUTING.md)

Gracias por ayudar a construir negociación agente-a-agente *zero-trust* y criptográficamente verificable. Pactwire es infraestructura de seguridad regida por una regla de ingeniería no negociable:

> **Toda garantía se demuestra frente a un adversario que intenta romperla.** Cualquier primitiva criptográfica, mejora del relay, regla del firewall, backend de firma por hardware o corrección debe llegar respaldada por pruebas deterministas, cobertura red-team (`H1`–`H10`) o fuzzer, cero código `unsafe`, cero avisos en `cargo audit` y checks de CI/Seguridad en verde.

---

## Tabla de Contenidos

1. [Configuración del Entorno Local](#1-configuración-del-entorno-local)
2. [Nomenclatura: Ramas, Commits, Scopes y Firma](#2-nomenclatura-ramas-commits-scopes-y-firma)
3. [Rutas de Contribución (de 15 Minutos a Criptografía)](#3-rutas-de-contribución)
4. [Ciclo de Vida de Pull Requests y Revisión](#4-ciclo-de-vida-de-pull-requests-y-revisión)
5. [Invariantes de Seguridad y Cadena de Suministro](#5-invariantes-de-seguridad-y-cadena-de-suministro)
6. [Registros de Decisiones de Arquitectura (ADRs)](#6-registros-de-decisiones-de-arquitectura-adrs)
7. [Proceso de Releases](#7-proceso-de-releases)

---

## 1. Configuración del Entorno Local

Requisitos: **Rust `1.89+`** (`rustup` con `rustfmt` y `clippy`), `git`, y opcionalmente `cargo-audit`, `gitleaks` y `docker`.

```bash
git clone https://github.com/CarSanoja/pactwire.git
cd pactwire

# Ejecuta la compuerta local completa antes de subir cambios
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo build --release --locked
./target/release/pactwire demo --out /tmp/pactwire-demo-receipt.json
./target/release/pactwire verify --file /tmp/pactwire-demo-receipt.json
./target/release/pactwire redteam
```

Validaciones de seguridad recomendadas en local:

```bash
cargo audit
gitleaks git --redact .
```

La compuerta de CI exige:
- `cargo fmt --check` (cero desviación de formato)
- `cargo clippy --locked --all-targets -- -D warnings` (cero advertencias)
- `cargo test --locked --all-targets` (`27` suites incluyendo `1,000` mutaciones deterministas del fuzzer y la suite red-team `H1`–`H10`)
- Build endurecido de Docker non-root (`uid=10001`) con sistema de archivos solo lectura ejecutando `pactwire redteam`

---

## 2. Nomenclatura: Ramas, Commits, Scopes y Firma

### Nomenclatura de Ramas (`<tipo>/<slug-en-kebab-case>`)

`main` está estrictamente protegida. Nunca hagas commits directos a `main`; ramifica siempre desde un `main` actualizado:

| Prefijo | Uso | Ejemplo |
| --- | --- | --- |
| `feat/` | Nueva capacidad, subcomando CLI, pack de contrato o herramienta MCP | `feat/pack-procurement-rfp` |
| `fix/` | Corrección determinista con prueba de regresión | `fix/ratchet-crossing-grace-window` |
| `sec/` | Endurecimiento, arreglo criptográfico/firewall/relay o supply-chain | `sec/pin-docker-digests` |
| `attack/` | Nuevo ataque adversarial `H1`–`H10+` o target de libFuzzer | `attack/webauthn-counter-rollback` |
| `docs/` | Documentación bilingüe EN/ES, diagramas o ADRs | `docs/adr-0002-pq-hybrid-kem` |
| `refactor/` | Limpieza interna sin cambios de comportamiento | `refactor/relay-store-eviction` |
| `ci/` | Workflows de GitHub Actions o contenedor Docker | `ci/add-arm64-linux-target` |
| `chore/` | Mantenimiento de dependencias o tareas operativas | `chore/bump-base64` |

### Conventional Commits y Títulos de PR

Cada commit y cada título de PR debe seguir [Conventional Commits](https://www.conventionalcommits.org/) (`PR Title & Convention Check` lo valida automáticamente en cada PR):

```text
<tipo>(<scope>): <resumen imperativo en minúsculas>
```

- **Tipos permitidos:** `feat`, `fix`, `sec`, `attack`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`, `chore` (agrega `!` antes de `:` en cambios incompatibles).
- **Scopes estándar:** `crypto`, `ratchet`, `hardware`, `firewall`, `pact`, `relay`, `onion`, `mcp`, `session`, `ledger`, `packs`, `llm`, `ui`, `redteam`, `fuzz`, `cli`, `docs`, `ci`, `deps`, `docker`.
- **Commits atómicos:** Cada commit debe cubrir un único cambio lógico (sin mezclar refactors, subidas de dependencias y nuevas funcionalidades).

### Certificado de Origen (DCO) y Firma Criptográfica

Firma el DCO en cada commit con `-s` certificando derecho a contribuir bajo Apache-2.0 (`web_commit_signoff_required` también lo exige desde la web de GitHub):

```bash
git commit -s -m "attack(firewall): add base32 split-secret exfiltration test"
```

- **Firma SSH/GPG (recomendada):** Activa `git config --global commit.gpgsign true` para mostrar la insignia **Verified** en GitHub.

---

## 3. Rutas de Contribución

### Ruta A — Añadir un Ataque Adversarial o Mutación del Fuzzer *(~15–30 min)*

1. Agrega un ataque reproducible en `src/redteam.rs` (`ATK-18+`) o una clase de mutación en `tests/fuzz_protocol.rs` / `fuzz/fuzz_targets/` intentando romper el cifrado E2E, Double Ratchet, `DisclosureFirewall`, verificación WebAuthn P-256 o el guardia anti-SSRF del relay.
2. Verifica que el ataque falle cerrado (*fail-closed*) sin `panic` ni desincronización de estado legítimo.
3. Actualiza `docs/en/BENCHMARKS.md` y `docs/es/BENCHMARKS.md` si añades una prueba `ATK-*`.

### Ruta B — Contribuir un Pack de Contrato o Receta MCP *(~15–30 min)*

1. Agrega una plantilla `DisclosureContract` o generador de cliente MCP en `src/packs.rs` (`pactwire init --pack ...` / `--client ...`).
2. Asegura protección explícita `never_disclose` y pruebas unitarias en `src/packs.rs`.
3. Documenta el pack en `README.md` y `README.es.md`.

### Ruta C — Extender Relay, Transporte o Workbench UI *(~30–60 min)*

1. Preserva las invariantes *zero-knowledge* del relay (cero texto claro, memoria acotada, *rate limit* por IP, lista blanca anti-SSRF) y CSP estricto (`script-src 'self'`, sin scripts ni handlers inline) en `src/ui.rs` / `src/hardware.rs`.
2. Añade pruebas de integración en `src/` y `tests/cli_integration.rs`.

### Ruta D — Modificar Núcleo Criptográfico, Ratchet, Firma por Hardware o Protocolo *(Requiere ADR)*

Todo cambio en `src/crypto.rs`, `src/hardware.rs`, `src/firewall.rs`, `src/pact.rs` o `src/relay.rs` es crítico para la seguridad:

1. Crea un ADR en `docs/adr/NNNN-titulo-corto.md` documentando el impacto en el modelo de amenazas, comportamiento *fail-closed*, zeroización de RAM y protección contra *downgrade*.
2. Obtén aprobación explícita de un **Mantenedor de Seguridad** (exigida automáticamente vía `.github/CODEOWNERS`).
3. Actualiza `docs/en/PROTOCOL_SPEC.md`, `docs/es/PROTOCOL_SPEC.md`, `docs/en/THREAT_MODEL.md` y `docs/es/THREAT_MODEL.md` en el mismo PR.

---

## 4. Ciclo de Vida de Pull Requests y Revisión

Todo PR hacia `main` debe superar todas las compuertas de protección de rama:

1. **Compuerta de CI y Contenedor:** `Rust fmt, clippy, tests, 1000-case fuzzer & H1-H10 redteam`, `Hardened Non-Root Rust Container` y `PR Title & Convention Check`.
2. **Compuerta de Seguridad y Supply-Chain:** `CodeQL (Rust)` (`0` alertas), `Secret Scanning (Gitleaks)` (`0` secretos), `Supply-Chain & Zero-Unsafe Audit` (Actions por SHA + `#![forbid(unsafe_code)]` + `Cargo.lock`) y `Dependency Review` (`0` vulnerabilidades moderadas o mayores).
3. **Revisión humana + CODEOWNERS:** al menos **1 aprobación** (y aprobación de Mantenedor de Seguridad en rutas cubiertas por `.github/CODEOWNERS`); las aprobaciones previas se descartan automáticamente ante nuevos pushes.
4. **Historial limpio y resolución:** rama al día con `main`, hilos de revisión resueltos, historial lineal, **squash merge** con título Conventional Commit y borrado automático de la rama origen.

---

## 5. Invariantes de Seguridad y Cadena de Suministro

Se rechazarán automáticamente los PRs que rompan cualquiera de estas reglas:

- **Cero código `unsafe`:** `#![forbid(unsafe_code)]` debe mantenerse en `src/lib.rs`, `src/main.rs` y `fuzz/fuzz_targets/*.rs`.
- **Criptografía auditada e higiene de RAM:** solo crates auditados de RustCrypto/Dalek; material secreto envuelto en `Zeroizing<[u8; 32]>`; prohibido inventar primitivas propias o inicializar nonces/salts con literales en cero.
- **Cero secretos en logs:** nunca imprimir contraseñas, claves privadas, códigos de invitación ni secretos crudos en stdout/stderr/errores.
- **Comportamiento *fail-closed*:** tramas AEAD alteradas, banderas `UP`/`UV` ausentes en WebAuthn, destinos onion fuera de lista blanca o JSON malformado se rechazan sin mutar estado.
- **Cero avisos de vulnerabilidad:** `Cargo.lock` siempre versionado y limpio bajo `cargo audit`.
- **Pinning inmutable en CI y Docker:** cada Action (`uses:`) fijada a SHA de 40 caracteres y cada imagen base en `Dockerfile` fijada por digest `@sha256:`.
- **Solo datos sintéticos:** jamás subir credenciales reales, PII ni endpoints reales de terceros.
- **Paridad bilingüe:** cambios en CLI, protocolo, modelo de amenazas o gobernanza deben actualizarse en inglés y español.

---

## 6. Registros de Decisiones de Arquitectura (ADRs)

Las decisiones mayores viven en `docs/adr/NNNN-titulo-corto.md` (ver [ADR-0001](../adr/0001-rust-forbid-unsafe-double-ratchet-and-hardware-signoff.md)). Todo ADR incluye **Context**, **Decision**, **Security Implications**, **Alternatives Considered** y **Consequences**.

---

## 7. Proceso de Releases

Pactwire sigue [Versionado Semántico 2.0.0](https://semver.org/). Las etiquetas `vX.Y.Z` están protegidas contra borrado y sobrescritura mediante un Tag Protection Ruleset y se publican exclusivamente desde `.github/workflows/release.yml`, generando binarios para Linux x86_64 y macOS arm64, `SHA256SUMS.txt` y atestación SLSA Build Provenance.

Consulta [GOVERNANCE.md](GOVERNANCE.md) para reglas de gobernanza y [SECURITY.md](SECURITY.md) para divulgación privada de vulnerabilidades.

Al enviar una contribución aceptas licenciarla bajo [Apache License 2.0](../../LICENSE).
