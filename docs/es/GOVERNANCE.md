# Gobernanza del Proyecto

> [Read in English](../../GOVERNANCE.md)

Este documento define cómo se gobierna Pactwire, cómo se toman decisiones técnicas y criptográficas, y cómo los contribuidores acceden al rol de mantenedor.

## Principios

1. **Evidencia adversarial por encima de jerarquía:** Las decisiones sobre protocolo, criptografía y firewall se basan en pruebas reproducibles (`H1`–`H10`), resultados del fuzzer y modelo de amenazas.
2. **Seguridad *fail-closed* primero:** Si la ergonomía entra en conflicto con confidencialidad E2E, `#![forbid(unsafe_code)]` o aislamiento de firma humana, prevalece la seguridad salvo ADR aceptado con opt-in explícito.
3. **Participación abierta:** Cualquier persona puede contribuir pruebas red-team, targets de fuzzing, packs de contratos, documentación o código bajo Apache-2.0.

## Roles y Permisos

| Rol | Responsabilidades | Permisos |
| --- | --- | --- |
| **Contribuidor** | Reporta bugs, propone vectores de ataque, packs de contratos, documentación y PRs según [CONTRIBUTING.md](CONTRIBUTING.md). | Lectura / PRs desde fork |
| **Revisor de Triaje** | Etiqueta issues, verifica reproducciones mínimas y revisa packs/documentación. | Triaje |
| **Mantenedor** | Revisa e integra PRs estándar, gestiona releases y cuida el roadmap. | Escritura + aprobación de PRs |
| **Mantenedor de Seguridad** | Custodia `SECURITY.md`, `.github/`, `src/crypto.rs`, `src/hardware.rs`, `src/firewall.rs`, `src/pact.rs`, `src/relay.rs`, `Cargo.toml`/`Cargo.lock` y gestiona avisos privados de vulnerabilidades. | Admin / compuerta `CODEOWNERS` |

La lista vigente vive en [MAINTAINERS.md](../../MAINTAINERS.md).

## Toma de Decisiones

- **Correcciones, pruebas, docs, packs y ataques red-team:** Consenso ágil — 1 aprobación de Mantenedor + todos los checks de CI, CodeQL (Rust), Gitleaks, Supply-Chain y Dependency Review en verde.
- **Cambios críticos de seguridad** (formato de red `pactwire-v3`, Double Ratchet `X25519`, WebAuthn P-256 / keystore, `DisclosureFirewall`, relay ciego/onion, dependencias criptográficas en `Cargo.toml` o workflows): Requieren ADR en `docs/adr/`, aprobación explícita de Mantenedor de Seguridad vía `.github/CODEOWNERS`, `0` vulnerabilidades en `cargo audit` y `100 %` en `H1`–`H10` + fuzzer de `1,000` casos.
- **Cambios incompatibles (*breaking*):** Requieren incremento SemVer, nota en `CHANGELOG.md` y guía de migración bilingüe.

## Acceso a Mantenedor y Continuidad

Quienes aporten **5+ PRs integrados** con rigor criptográfico, pruebas y revisiones constructivas pueden ser nominados a Mantenedor. Tras 6+ meses de inactividad sin aviso, un mantenedor pasa a estado **Emérito** revocando credenciales de escritura bajo mínimo privilegio.
