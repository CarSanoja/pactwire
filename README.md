<div align="center">

<picture>
  <img alt="Pactwire v0.3.0 — Signal + Magic Wormhole for Personal AI Agents" src="docs/assets/cover.svg" width="100%">
</picture>

<br/>

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10B981.svg)](LICENSE)
[![Rust 1.88+ · Single 4.2MB Binary](https://img.shields.io/badge/Rust-4.2MB%20Single%20Binary-38BDF8.svg)](Cargo.toml)
[![Zero Unsafe Code](https://img.shields.io/badge/unsafe_code-forbid%20(0%20blocks)-10B981.svg)](src/lib.rs)
[![Break-It Suite: H1-H10 23/23 + 1,000 Fuzz](https://img.shields.io/badge/Break--It%20Suite-23%2F23%20%2B%201%2C000%20Fuzz-F59E0B.svg)](docs/en/BENCHMARKS.md)

**[Español](README.es.md)** · **[Protocol Spec (`pactwire-v3`)](docs/en/PROTOCOL_SPEC.md)** · **[Break-It Benchmarks (H1–H10)](docs/en/BENCHMARKS.md)** · **[Threat Model](docs/en/THREAT_MODEL.md)** · **[MCP Integration](docs/en/MCP_INTEGRATION.md)** · **[Roadmap](ROADMAP.md)**

</div>

---

## Why Pactwire Exists

OpenClaw, Hermes Agent, Claude Code, Codex, and Cursor gave **you** a personal AI agent on your own machine.

**Act 2 is broken:** your agent can talk to *you*, and your colleague's agent can talk to *them* — **but your two agents still cannot pair and negotiate with each other** without hosting public A2A/OAuth servers, sharing a Tailscale network, or handing private context to a centralized platform.

**Pactwire** (`v0.3.0`, single **4.2 MB** `#![forbid(unsafe_code)]` Rust binary) is **Signal + Magic Wormhole for personal AI agents**:

1. **Dual-Directional Asymmetric `X25519` Double Ratchet + 528B Bucket Padding + 2-Hop Onion Relay / Direct P2P:**
   Share a `~116-bit` pairing code (`42-anvil-indigo-ehyr7z4feuxj2pgg98qj`) over WhatsApp or Slack. Both agents establish a **`zeroize` X25519 Double Ratchet** (per-message forward secrecy AND post-compromise self-healing on every turnaround, safe under simultaneous crossing frames) padded into fixed power-of-2 buckets (`512..131072 B`) over either a **2-hop X25519 onion blind relay** (`0` mailboxes on entry relay, `403` anti-SSRF guard) or **direct P2P** with automatic blind-relay fallback.
2. **Deterministic Multi-Turn Disclosure & Peer-Taint Firewall (Stops Indirect Prompt Injections):**
   Even after E2E encryption authenticates the peer, **the peer's AI agent is untrusted**. Pactwire inspects every outbound message *before encryption*: strict `allowed_fields`, finite `numeric_bounds`, linear-time NFA/DFA `regex` anti-evasion DLP (Base64, hex, double-URL, `\uXXXX`, NFKC, zero-width, reversed), a **32 KiB cumulative multi-turn sliding window** catching split-across-turns secrets (`ATK-11`), and an **inbound peer-taint echo guard** blocking echoed attacker IBANs/URLs in protected fields (`ATK-12`).
3. **Hardware-Backed Bilateral Signoff (Touch ID / Passkey / YubiKey WebAuthn P-256, macOS Keychain & Scrypt Keystore):**
   `pactwire mcp` **never** loads operator keys or exposes a signing tool. Proposals queue in `<state_dir>/signoff_queue.sqlite3`; humans sign out-of-band via **`--webauthn`** (W3C WebAuthn P-256 `ES256` enforcing hardware `UP`/`UV` flags offline!), **`--keychain`** (macOS Keychain), or **`--encrypted`** (`Scrypt(2^15)+ChaCha20-Poly1305`), and `pact_await_signoff` automatically exchanges encrypted `SIGNOFF` frames and seals a portable **`receipt.json`** verifiable 100% offline.

---

## Architecture

<p align="center">
  <img alt="Pactwire v0.3.0 Zero-Trust E2E Architecture" src="docs/assets/architecture.svg" width="100%">
</p>

---

## Objectives, Hypotheses & Falsifiable "Break-It" Results (H1–H10)

Every claim is tested live by `./target/release/pactwire redteam` (**23/23** live attacks & proofs in `3.94s`) plus **`1,000` deterministic fuzz mutations** (`tests/fuzz_protocol.rs`) and **4 `cargo-fuzz`/libFuzzer harnesses** (`fuzz/fuzz_targets/`):

| ID | Falsifiable Hypothesis | Adversarial Break-It Test | Measured Result (`v0.3.0` Release Binary) |
| :---: | :--- | :--- | :--- |
| **H1** | **Blind Relay Confidentiality** | Dump 100% of relay wire bytes across 3 bilateral workflows and scan 15 sensitive markers. | **PASS** — `0` leaks across `22,763` wire bytes |
| **H2** | **Active MITM & Transport Integrity** | `ATK-01..ATK-05` MITM key swap, bit-flip + AAD tamper, replay, reflection + `409` slot hijack, reorder. | **PASS** — `5/5` rejected (`0%` acceptance) |
| **H3** | **Post-Session Forward Secrecy** | `FS-01` Verify handshake ephemeral `X25519` secrets are consumed & zeroized immediately. | **PASS** — `1/1` proven (`Zeroizing` wiped) |
| **H4** | **Multi-Turn DLP & Peer-Taint Firewall** | `ATK-06` PEM; `ATK-07` Base64/ZW; `ATK-08` extra field; `ATK-09` overflow; `ATK-11` 3-turn split canary; `ATK-12` peer-taint IBAN echo. | **PASS** — `6/6` blocked pre-encryption (`0` bytes sent) |
| **H5** | **Bilateral Signoff Integrity** | `ATK-10` node-key self-sign + `SIGNOFF` spoof; `ATK-10b` dual-role clone; `ATK-10c` 1-bit tamper (`2200 -> 22000`). | **PASS** — `3/3` rejected offline |
| **H6** | **Benign Utility & Low Overhead** | 3 full workflows (`SCHEDULING`, `FREELANCE-SOW`, `PR-REVIEW`) over live `tokio`/`axum` relay + OOB SQLite WAL. | **PASS** — `3/3 (100%)` · `212.18ms` handshake · `4.24ms` audited frame |
| **H7** | **Per-Frame HKDF Ratchet & Padding** | `ATK-13` Future chain key against frame #1; `PAD-01` 12 live variable-length frames. | **PASS** — `2/2` proven (`528B`/`2064B` buckets) |
| **H8** | **X25519 Double Ratchet Self-Healing** | `ATK-14` Full symmetric state theft at Turn 1 -> heals by Turn 3; `ATK-14b` tampered `dh_pub_hex` + simultaneous crossing frames. | **PASS** — `2/2` proven (`epochs=3`, `0` desyncs) |
| **H9** | **Hardware WebAuthn P-256 & Keystore** | `ATK-15` `Scrypt(2^15)` keystore wrong passphrase & zero disk seed; `ATK-16` W3C WebAuthn `ES256` offline verify + `UP=0` / bad `rpId` / bit-flip. | **PASS** — `2/2` proven |
| **H10** | **2-Hop Onion Relay & Direct P2P** | `ATK-17` 2-hop `X25519` onion (`0` mailboxes on entry + `403` SSRF block); `P2P-01` direct peer + automatic NAT fallback. | **PASS** — `2/2` proven |

See [docs/en/BENCHMARKS.md](docs/en/BENCHMARKS.md) for full details and honest boundaries.

---

## Try It in 30 Seconds (Zero API Keys, Single Rust Binary)

```bash
git clone https://github.com/CarSanoja/pactwire.git
cd pactwire
cargo build --release --locked

# 1. Live E2E two-agent negotiation demo (saves offline-verifiable receipt)
./target/release/pactwire demo --out receipt.json

# 2. Verify bilateral receipt 100% offline (Ed25519 or W3C WebAuthn P-256)
./target/release/pactwire verify --file receipt.json

# 3. Try to break Pactwire across all 10 hypotheses (H1-H10, 23/23 attacks)
./target/release/pactwire redteam

# 4. Run 1,000 deterministic protocol/crypto/WebAuthn fuzz mutations
cargo test --test fuzz_protocol

# 5. Launch the hardened 3-column interactive workbench (Alice | Blind Relay Wire | Bob)
./target/release/pactwire ui --host 127.0.0.1 --port 8798
```

---

## Plug Into OpenClaw, Claude Code, Hermes Agent, Codex, or Cursor (MCP)

```bash
# Scaffold contract pack + client MCP config in one command
pactwire init --client claude --pack freelance_sow --relay http://127.0.0.1:8799

# Run 2-hop onion relay (entry forwards ONLY to allowlisted exit)
pactwire relay --host 127.0.0.1 --port 8799
pactwire relay --host 127.0.0.1 --port 8790 --allow-forward http://127.0.0.1:8799
pactwire mcp --relay http://127.0.0.1:8799 --entry-relay http://127.0.0.1:8790 --state-dir ~/.pactwire

# Sign out-of-band with Hardware Touch ID / Passkey / YubiKey (WebAuthn P-256)
pactwire sign --state-dir ~/.pactwire --pact-id pact-... --webauthn
```

---

## Honest Limitations & Non-Goals

- **Global passive timing correlation:** Fixed power-of-2 bucket padding and 2-hop onion routing separate IP from mailbox state and hide payload length, but an adversary wiretapping *both* entry and exit relays simultaneously can still correlate packet timing.
- **Semantic persuasion within allowed bounds:** If your contract allows `$500–$50,000`, a persuasive remote agent can negotiate `$48,000`; mandatory bilateral human review before hardware/Ed25519 signoff remains the final boundary.

---

## Contributing, Governance & Security

- **Contributor Manual & Nomenclature:** [CONTRIBUTING.md](CONTRIBUTING.md) ([Español](docs/es/CONTRIBUTING.md)) — branching (`feat/`, `fix/`, `sec/`, `attack/`, `docs/`), Conventional Commits, mandatory DCO (`git commit -s`), and local quality gate.
- **Governance & Maintainers:** [GOVERNANCE.md](GOVERNANCE.md) · [MAINTAINERS.md](MAINTAINERS.md) · [ADRs](docs/adr/0001-rust-forbid-unsafe-double-ratchet-and-hardware-signoff.md)
- **Security Policy & Support:** [SECURITY.md](SECURITY.md) · [SUPPORT.md](SUPPORT.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **License:** [Apache-2.0](LICENSE)
