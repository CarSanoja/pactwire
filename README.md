<div align="center">

<picture>
  <img alt="Pactwire v0.2.0 — Signal + Magic Wormhole for Personal AI Agents" src="docs/assets/cover.svg" width="100%">
</picture>

<br/>

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10B981.svg)](LICENSE)
[![Rust 1.88+ · Single 4.0MB Binary](https://img.shields.io/badge/Rust-4.0MB%20Single%20Binary-38BDF8.svg)](Cargo.toml)
[![Zero Unsafe Code](https://img.shields.io/badge/unsafe_code-forbid%20(0%20blocks)-10B981.svg)](src/lib.rs)
[![Break-It Suite: 17/17 Blocked + 550 Fuzz Cases](https://img.shields.io/badge/Break--It%20Suite-17%2F17%20Blocked%20%2B%20550%20Fuzz-F59E0B.svg)](docs/en/BENCHMARKS.md)

**[Español](README.es.md)** · **[Protocol Spec (`pactwire-v2`)](docs/en/PROTOCOL_SPEC.md)** · **[Break-It Benchmarks (H1–H7)](docs/en/BENCHMARKS.md)** · **[Threat Model](docs/en/THREAT_MODEL.md)** · **[MCP Integration](docs/en/MCP_INTEGRATION.md)** · **[Roadmap](ROADMAP.md)**

</div>

---

## Why Pactwire Exists

OpenClaw, Hermes Agent, Claude Code, Codex, and Cursor gave **you** a personal AI agent on your own machine.

**Act 2 is broken:** your agent can talk to *you*, and your colleague's agent can talk to *them* — **but your two agents still cannot pair and negotiate with each other** without hosting public A2A/OAuth servers, sharing a Tailscale network, or handing private context to a centralized platform.

**Pactwire** (`v0.2.0`, single **4.0 MB** `#![forbid(unsafe_code)]` Rust binary) is **Signal + Magic Wormhole for personal AI agents**:

1. **One short code pairs two people's agents E2E-encrypted behind any NAT (`zeroize` + HKDF Ratchet + Bucket Padding):**
   Share a `~116-bit` pairing code (`42-anvil-indigo-ehyr7z4feuxj2pgg98qj`) over WhatsApp or Slack. Both agents establish an ephemeral **X25519 + Ed25519 + Scrypt + ChaCha20-Poly1305** tunnel with **per-frame HKDF chain ratcheting** (per-message forward secrecy) and **fixed power-of-2 bucket padding (`512..131072 B`)** over an async `tokio`/`axum` **zero-knowledge blind relay** (sees **0 plaintext bytes**, **0 identities**, and **0 payload lengths**).
2. **Deterministic Multi-Turn Disclosure & Peer-Taint Firewall (Stops Indirect Prompt Injections):**
   Even after E2E encryption authenticates the peer, **the peer's AI agent is untrusted**. Pactwire inspects every outbound message *before encryption*: strict `allowed_fields`, finite `numeric_bounds`, linear-time NFA/DFA `regex` anti-evasion DLP (Base64, hex, double-URL, `\uXXXX`, NFKC, zero-width, reversed), a **32 KiB cumulative multi-turn sliding window** catching split-across-turns secrets (`ATK-11`), and an **inbound peer-taint echo guard** blocking echoed attacker IBANs/URLs in protected fields (`ATK-12`).
3. **Agents Negotiate; Humans Sign Ed25519 Bilateral Pacts Out-of-Band (Zero Copy-Paste):**
   `pactwire mcp` **never** loads your human signing key (`operator.key`) or exposes a signing tool. Proposals are queued in `<state_dir>/signoff_queue.sqlite3`; both humans run `pactwire sign` in isolated terminals, and `pact_await_signoff` automatically exchanges encrypted `SIGNOFF` frames and seals a portable **`receipt.json`** verifiable 100% offline (`pactwire verify --file receipt.json`).

---

## Architecture

<p align="center">
  <img alt="Pactwire v0.2.0 Zero-Trust E2E Architecture" src="docs/assets/architecture.svg" width="100%">
</p>

---

## Objectives, Hypotheses & Falsifiable "Break-It" Results (H1–H7)

Every claim in this repository is tested live by `./target/release/pactwire redteam` (running real RustCrypto/Dalek primitives, a live `tokio`/`axum` blind relay, real SQLite WAL ledgers, and 17 adversarial security assertions) plus a **550-case deterministic protocol fuzzer** (`tests/fuzz_protocol.rs`):

| ID | Falsifiable Hypothesis | Adversarial Break-It Test | Measured Result (`v0.2.0` Release Binary) |
| :---: | :--- | :--- | :--- |
| **H1** | **Blind Relay Confidentiality:** Relay inspecting 100% of wire bytes learns 0 plaintext terms, budgets, invites, or keys. | Dump all raw bytes stored at the blind relay across 3 full bilateral workflows and scan for 15 sensitive markers. | **PASS** — `0` leaks across `20,075` raw wire bytes |
| **H2** | **Active MITM & Transport Integrity:** Malicious relay substituting keys, flipping bits, swapping AAD, replaying, reflecting, hijacking slots, or reordering fails closed. | `ATK-01` MITM key swap; `ATK-02` bit-flip + AAD tamper; `ATK-03` replay; `ATK-04` reflection + `409` slot hijack; `ATK-05` reorder. | **PASS** — `5/5` rejected (`0%` acceptance) |
| **H3** | **Post-Session Forward Secrecy:** Post-session compromise of long-term `node.key` files cannot decrypt recorded wire traffic. | `FS-01` Verify ephemeral `X25519` secrets are consumed & zeroized immediately upon `complete()`. | **PASS** — `1/1` proven (`Zeroizing` wiped) |
| **H4** | **Multi-Turn Disclosure & Peer-Taint Firewall:** A prompt-injected local agent trying to leak keys/canaries (raw, encoded, or split across 3 turns) or echo peer-injected IBANs sends **0 unauthorized bytes**. | `ATK-06` PEM key; `ATK-07` Base64 + zero-width canary; `ATK-08` undeclared field; `ATK-09` numeric overflow; `ATK-11` 3-turn split canary; `ATK-12` peer-taint IBAN echo. | **PASS** — `6/6` blocked pre-encryption (`0` bytes sent) |
| **H5** | **Bilateral Human Signoff Integrity:** Neither agent nor single operator can forge a receipt; 1-bit term tampering fails offline verification. | `ATK-10` node-key self-sign + `SIGNOFF` frame spoof; `ATK-10b` single-operator dual-role clone; `ATK-10c` post-signoff tamper (`2200 -> 22000`). | **PASS** — `3/3` forgery/tamper attempts rejected offline |
| **H6** | **Benign Utility & Low Overhead:** Pairing, multi-turn negotiation, automatic OOB dual signoff, and SQLite audit verification succeed at interactive speed. | Run 3 full workflows (`SCHEDULING`, `FREELANCE-SOW`, `PR-REVIEW`) over live loopback `tokio`/`axum` relay + `synchronous=FULL` SQLite WAL. | **PASS** — `3/3 (100%)` · `163.03ms` avg bilateral handshake · `4.79ms` avg ratcheted+padded+audited frame |
| **H7** | **Per-Frame HKDF Ratchet & Bucket Padding:** Compromising a future chain key cannot decrypt past frames; relay cannot distinguish short vs long payloads by size. | `ATK-13` Decrypt frame #1 using leaked future chain key after frame #2; `PAD-01` Verify wire lengths across 12 live variable-length frames. | **PASS** — `2/2` proven (`ATK-13` AEAD reject; 12/12 frames exact `528B`/`2064B` buckets) |

Plus **`550/550` deterministic protocol fuzz cases** (`cargo test --test fuzz_protocol`) passing in `1.73s` with **0 panics, 0 ratchet desyncs, and 0 bypasses**. See [docs/en/BENCHMARKS.md](docs/en/BENCHMARKS.md).

---

## Try It in 30 Seconds (Zero API Keys, Single Rust Binary)

```bash
git clone https://github.com/CarSanoja/pactwire.git
cd pactwire
cargo build --release --locked

# 1. Run the live E2E two-agent negotiation demo (saves offline-verifiable receipt)
./target/release/pactwire demo --out receipt.json

# 2. Verify the Ed25519 bilateral receipt completely offline (0 network calls)
./target/release/pactwire verify --file receipt.json

# 3. Try to break Pactwire across all 7 hypotheses (H1-H7, 17/17 attacks)
./target/release/pactwire redteam

# 4. Launch the hardened 3-column interactive workbench (Alice | Blind Relay Wire | Bob)
./target/release/pactwire ui --host 127.0.0.1 --port 8798
```

---

## Plug Into OpenClaw, Claude Code, Hermes Agent, Codex, or Cursor (MCP)

Scaffold your contract pack and MCP configuration in one command:

```bash
pactwire packs
pactwire init --client claude --pack freelance_sow --relay http://127.0.0.1:8799
# Supported --client: claude | openclaw | hermes | cursor | codex
```

Start a self-hosted async blind relay (or run in hardened non-root Docker):

```bash
pactwire relay --host 127.0.0.1 --port 8799
```

When two agents converge on terms (`pact_propose_agreement` + `pact_await_signoff`), each human operator inspects and signs out-of-band in an isolated terminal — **the running MCP server picks up the signature automatically via SQLite WAL without ever touching `operator.key`**:

```bash
pactwire sign --state-dir /path/to/.pactwire --list
pactwire sign --state-dir /path/to/.pactwire --pact-id pact-... --operator-key ~/.pactwire-operator/operator.key
```

You can also pair two live terminals directly (`pactwire invite` / `pactwire join`) or run an optional live LLM negotiator (`pactwire agent --llm ollama --model llama3.2 ...`) protected by the same deterministic `DisclosureFirewall`.

---

## Honest Limitations & Non-Goals

- **Compromised same-OS-user account:** If a shell-capable agent runs under the exact OS user that owns `operator.key`, it can read that file. Isolate `operator.key` in a separate OS user or container (FIDO2/Passkey hardware signoff is planned for `v0.3.0`).
- **Timing & IP metadata at the blind relay:** Fixed power-of-2 bucket padding hides exact payload lengths, but the relay still sees packet timestamps, bucket tier (`528 B` vs `2064 B`), and client IPs (multi-hop federated relays planned for `v0.3.0`).
- **Semantic persuasion within allowed bounds:** If your contract allows `$500–$50,000`, a persuasive remote agent can negotiate `$48,000`; mandatory bilateral human review before Ed25519 signoff is the final boundary.
