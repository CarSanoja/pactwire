# Contributor Manual

> [Leer Manual de Contribuciones en Español](docs/es/CONTRIBUTING.md)

Thank you for helping build zero-trust, cryptographically verifiable agent-to-agent negotiation. Pactwire is security infrastructure governed by one non-negotiable engineering rule:

> **Every claim is proven by an adversary that tries to break it.** Any new cryptographic primitive, relay feature, disclosure rule, hardware signoff backend, or bug fix must ship with deterministic tests, red-team (`H1`–`H10`) or fuzzer coverage, zero `unsafe` code, zero `cargo audit` advisories, and clean CI/Security checks.

---

## Table of Contents

1. [Development Environment Setup](#1-development-environment-setup)
2. [Nomenclature: Branches, Commits, Scopes & Signing](#2-nomenclature-branches-commits-scopes--signing)
3. [Contribution Tracks (15-Minute to Deep Crypto)](#3-contribution-tracks)
4. [Pull Request & Code Review Lifecycle](#4-pull-request--code-review-lifecycle)
5. [Security & Supply-Chain Invariants](#5-security--supply-chain-invariants)
6. [Architecture Decision Records (ADRs)](#6-architecture-decision-records-adrs)
7. [Release & Maintainer Process](#7-release--maintainer-process)

---

## 1. Development Environment Setup

Requirements: **Rust `1.89+`** (`rustup` with `rustfmt` and `clippy`), `git`, and optionally `cargo-audit`, `gitleaks`, and `docker`.

```bash
git clone https://github.com/CarSanoja/pactwire.git
cd pactwire

# Run the full local verification gate before pushing
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo build --release --locked
./target/release/pactwire demo --out /tmp/pactwire-demo-receipt.json
./target/release/pactwire verify --file /tmp/pactwire-demo-receipt.json
./target/release/pactwire redteam
```

Recommended local security checks:

```bash
cargo audit
gitleaks git --redact .
```

The CI gate enforces:
- `cargo fmt --check` (zero formatting drift)
- `cargo clippy --locked --all-targets -- -D warnings` (zero warnings)
- `cargo test --locked --all-targets` (`27` suites including `1,000` deterministic fuzz mutations and live `H1`–`H10` red-team suite)
- Hardened non-root (`uid=10001`), read-only rootfs Docker build executing `pactwire redteam`

---

## 2. Nomenclature: Branches, Commits, Scopes & Signing

### Branch Naming (`<type>/<kebab-case-slug>`)

`main` is strictly protected. Never commit directly to `main`. Always branch from an up-to-date `main`:

| Prefix | Use Case | Example |
| --- | --- | --- |
| `feat/` | New capability, CLI subcommand, contract pack, or MCP tool | `feat/pack-procurement-rfp` |
| `fix/` | Deterministic bug fix with regression test | `fix/ratchet-crossing-grace-window` |
| `sec/` | Hardening, crypto/firewall/relay fix, or supply-chain upgrade | `sec/pin-docker-digests` |
| `attack/` | New `H1`–`H10+` adversarial break-it test or libFuzzer target | `attack/webauthn-counter-rollback` |
| `docs/` | Bilingual EN/ES documentation, diagrams, or ADRs | `docs/adr-0002-pq-hybrid-kem` |
| `refactor/` | Behavior-preserving internal cleanup | `refactor/relay-store-eviction` |
| `ci/` | GitHub Actions workflows or container build adjustments | `ci/add-arm64-linux-target` |
| `chore/` | Dependency maintenance or non-functional housekeeping | `chore/bump-base64` |

### Conventional Commits & PR Titles

Every commit and every PR title must follow [Conventional Commits](https://www.conventionalcommits.org/) (`PR Title & Convention Check` enforces this automatically on every PR):

```text
<type>(<scope>): <imperative lowercase summary>
```

- **Allowed types:** `feat`, `fix`, `sec`, `attack`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`, `chore` (append `!` before `:` for breaking changes).
- **Standard scopes:** `crypto`, `ratchet`, `hardware`, `firewall`, `pact`, `relay`, `onion`, `mcp`, `session`, `ledger`, `packs`, `llm`, `ui`, `redteam`, `fuzz`, `cli`, `docs`, `ci`, `deps`, `docker`.
- **Atomic commits:** Keep each commit focused on one logical change (do not bundle unrelated refactors, dependency bumps, and feature edits together).

### Developer Certificate of Origin (DCO) & Cryptographic Signing

Sign off every commit with `-s` to certify you have the right to contribute under Apache-2.0 (`web_commit_signoff_required` also enforces this for web edits):

```bash
git commit -s -m "attack(firewall): add base32 split-secret exfiltration test"
```

- **SSH/GPG signing (recommended):** Enable `git config --global commit.gpgsign true` so commits display the GitHub **Verified** badge.

---

## 3. Contribution Tracks

### Track A — Add an Adversarial Break-It Test or Fuzzer Mutation *(~15–30 min)*

1. Add a reproducible attack test to `src/redteam.rs` (`ATK-18+`) or a mutation class to `tests/fuzz_protocol.rs` / `fuzz/fuzz_targets/` actively trying to break E2E secrecy, Double Ratchet sync, `DisclosureFirewall`, WebAuthn P-256 verification, or blind-relay SSRF bounds.
2. Confirm the attack is blocked fail-closed without panicking or desynchronizing legitimate state.
3. Update `docs/en/BENCHMARKS.md` and `docs/es/BENCHMARKS.md` if adding a named `ATK-*` proof.

### Track B — Contribute an Audited Disclosure Contract Pack or MCP Client Recipe *(~15–30 min)*

1. Add a new built-in `DisclosureContract` template or MCP client config generator in `src/packs.rs` (`pactwire init --pack ...` / `--client ...`).
2. Ensure every secret field has an explicit `never_disclose` guard and unit tests in `src/packs.rs`.
3. Document the pack in `README.md` and `README.es.md`.

### Track C — Extend Relay, Transport, or Workbench UI *(~30–60 min)*

1. Preserve strict zero-knowledge relay invariants (no plaintext, no invite codes, bounded memory, per-IP rate limiting, anti-SSRF allowlist) and strict CSP (`script-src 'self'`, no inline scripts/handlers) in `src/ui.rs` / `src/hardware.rs`.
2. Add end-to-end integration tests in `src/` and `tests/cli_integration.rs`.

### Track D — Modify Cryptographic Core, Ratchet, Hardware Signoff, or Wire Protocol *(ADR Required)*

Changes to `src/crypto.rs`, `src/hardware.rs`, `src/firewall.rs`, `src/pact.rs`, or `src/relay.rs` are security-critical:

1. Open an ADR in `docs/adr/NNNN-short-kebab-title.md` explaining threat-model impact, fail-closed semantics, RAM zeroization, and downgrade protection.
2. Obtain explicit approval from a **Security Maintainer** (enforced automatically via `.github/CODEOWNERS`).
3. Update `docs/en/PROTOCOL_SPEC.md`, `docs/es/PROTOCOL_SPEC.md`, `docs/en/THREAT_MODEL.md`, and `docs/es/THREAT_MODEL.md` in the same PR.

---

## 4. Pull Request & Code Review Lifecycle

Every PR targeting `main` must pass all mandatory branch protection gates before merge:

1. **Automated CI & Container Gate:** `Rust fmt, clippy, tests, 1000-case fuzzer & H1-H10 redteam`, `Hardened Non-Root Rust Container`, and `PR Title & Convention Check`.
2. **Automated Security & Supply-Chain Gate:** `CodeQL (Rust)` (`0` alerts), `Secret Scanning (Gitleaks)` (`0` leaks), `Supply-Chain & Zero-Unsafe Audit` (SHA-pinned Actions + `#![forbid(unsafe_code)]` + `Cargo.lock`), and `Dependency Review` (`0` moderate+ vulnerabilities).
3. **Human & CODEOWNERS Review:** At least **1 approving review** (including explicit Security Maintainer review for protected paths in `.github/CODEOWNERS`); stale approvals are dismissed automatically on new pushes.
4. **Clean History & Resolution:** Branch must be up to date with `main`, all review threads resolved, linear history enforced, **squash merge** with a Conventional Commit title, and automatic branch deletion after merge.

---

## 5. Security & Supply-Chain Invariants

PRs violating any of these invariants will be rejected automatically:

- **Zero `unsafe` code:** `#![forbid(unsafe_code)]` MUST stay enabled in `src/lib.rs`, `src/main.rs`, and `fuzz/fuzz_targets/*.rs`.
- **Audited cryptography & RAM hygiene:** Use audited RustCrypto/Dalek crates only; wrap secret key material in `Zeroizing<[u8; 32]>`; never write custom cryptographic primitives or zero-literal nonces/salts.
- **No secret logging:** Never print passphrases, private keys, invite codes, or raw secrets to stdout/stderr/error strings.
- **Fail-closed defaults:** Tampered AEAD frames, missing WebAuthn `UP`/`UV` flags, unallowlisted onion forward hosts, invalid URL schemes, or malformed JSON must always reject without mutating state.
- **Zero known advisories:** `Cargo.lock` must stay committed and clean under `cargo audit`.
- **Immutable CI & Docker pinning:** Every GitHub Action (`uses:`) must be pinned to a 40-char commit SHA and every `Dockerfile` base image must be pinned by `@sha256:` digest.
- **Synthetic fixtures only:** Never commit real credentials, PII, or live third-party endpoints.
- **Bilingual parity:** User-facing CLI, protocol, threat-model, and governance updates must be reflected in both English (`README.md`, `docs/en/`) and Spanish (`README.es.md`, `docs/es/`).

---

## 6. Architecture Decision Records (ADRs)

Significant architectural or protocol decisions live in `docs/adr/NNNN-short-kebab-title.md` (see [ADR-0001](docs/adr/0001-rust-forbid-unsafe-double-ratchet-and-hardware-signoff.md)). Every ADR documents **Context**, **Decision**, **Security Implications**, **Alternatives Considered**, and **Consequences**.

---

## 7. Release & Maintainer Process

Pactwire follows [Semantic Versioning 2.0.0](https://semver.org/). Release tags (`vX.Y.Z`) are protected against deletion and force-updates by a repository Tag Protection Ruleset and are built exclusively via `.github/workflows/release.yml`, producing Linux x86_64 and macOS arm64 binaries, `SHA256SUMS.txt`, and SLSA Build Provenance attestations.

For roles and governance rules, see [GOVERNANCE.md](GOVERNANCE.md). For private vulnerability reporting, see [SECURITY.md](SECURITY.md).

By submitting a contribution, you agree that your work is licensed under the [Apache License 2.0](LICENSE).
