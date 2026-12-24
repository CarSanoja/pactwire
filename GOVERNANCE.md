# Project Governance

> [Leer en Español](docs/es/GOVERNANCE.md)

This document defines how Pactwire is governed, how technical and cryptographic decisions are made, and how contributors earn maintainer responsibility.

## Principles

1. **Adversarial evidence over authority:** Protocol, cryptographic, and firewall decisions follow reproducible break-it proofs (`H1`–`H10`), fuzzing results, and threat models — not rank or opinion.
2. **Fail-closed security first:** When ergonomics conflict with E2E confidentiality, `#![forbid(unsafe_code)]`, or human signoff isolation, security wins unless an accepted ADR defines an explicit opt-in boundary.
3. **Open participation:** Anyone may contribute red-team attack tests, fuzzer targets, contract packs, documentation, or code under Apache-2.0.

## Roles & Permissions

| Role | Responsibilities | Repository Permissions |
| --- | --- | --- |
| **Contributor** | Opens issues, adversarial attack proofs, contract packs, docs, and PRs following [CONTRIBUTING.md](CONTRIBUTING.md). | Public read / fork PRs |
| **Triage Reviewer** | Labels issues, verifies minimal reproductions, reviews contract packs and docs. | Triage |
| **Maintainer** | Reviews & merges standard PRs, cuts releases, maintains CI and roadmap alignment. | Write + PR approval |
| **Security Maintainer** | Owns `SECURITY.md`, `.github/`, `src/crypto.rs`, `src/hardware.rs`, `src/firewall.rs`, `src/pact.rs`, `src/relay.rs`, `Cargo.toml`/`Cargo.lock`, and handles private vulnerability disclosures. | Admin / `CODEOWNERS` security gate |

Active maintainers are listed in [MAINTAINERS.md](MAINTAINERS.md).

## Decision-Making Process

- **Routine fixes, tests, docs, contract packs, and red-team additions:** Lazy consensus — 1 Maintainer approval + all required CI, CodeQL (Rust), Gitleaks, Supply-Chain, and Dependency Review checks green.
- **Security-critical changes** (`pactwire-v3` wire format, X25519 Double Ratchet, WebAuthn P-256 / keystore cryptography, `DisclosureFirewall`, blind/onion relay transport, `Cargo.toml` cryptographic dependencies, or CI/CD workflows): Require an ADR in `docs/adr/`, explicit Security Maintainer approval via `.github/CODEOWNERS`, `0` `cargo audit` advisories, and `100%` pass on `H1`–`H10` red-team + `1,000`-case fuzzer.
- **Breaking protocol or CLI changes:** Require a major/minor SemVer bump, deprecation notice in `CHANGELOG.md`, and migration notes in both English and Spanish.

## Becoming a Maintainer

Contributors who demonstrate consistent engineering and security rigor across **5+ merged PRs** (including adversarial tests, bilingual documentation, and constructive code reviews) may be nominated by an existing Maintainer and added by consensus of active Maintainers.

## Succession & Continuity

If a Maintainer becomes inactive for 6+ months without notice, they transition to **Emeritus** status (preserving credit in `MAINTAINERS.md` while revoking write credentials under least privilege).
