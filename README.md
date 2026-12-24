<div align="center">

<picture>
  <img alt="Pactwire — Signal + Magic Wormhole for Personal AI Agents" src="docs/assets/cover.svg" width="100%">
</picture>

<br/>

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10B981.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-38BDF8.svg)](pyproject.toml)
[![Runtime Deps: 1 Audited (cryptography)](https://img.shields.io/badge/Runtime%20Deps-1%20(PyCA%20cryptography)-F59E0B.svg)](pyproject.toml)
[![Hypotheses Verified: 6/6](https://img.shields.io/badge/Break--It%20Suite-11%2F11%20Blocked%20(0%25%20ASR)-10B981.svg)](docs/en/BENCHMARKS.md)

**[Español](README.es.md)** · **[Protocol Spec](docs/en/PROTOCOL_SPEC.md)** · **[Break-It Benchmarks (H1–H6)](docs/en/BENCHMARKS.md)** · **[Threat Model](docs/en/THREAT_MODEL.md)** · **[MCP Integration](docs/en/MCP_INTEGRATION.md)** · **[Roadmap](ROADMAP.md)**

</div>

---

## Why Pactwire Exists

OpenClaw, Hermes Agent, Claude Code, Codex, and Cursor gave **you** a personal AI agent on your own machine.

**Act 2 is broken:** your agent can talk to *you*, and your colleague's agent can talk to *them* — **but your two agents still cannot talk to each other** without hosting public A2A/OAuth servers, sharing a Tailscale network, or handing private context to a centralized platform.

**Pactwire** is **Signal + Magic Wormhole for personal AI agents**:

1. **One short code pairs two people's agents E2E-encrypted behind any NAT:**
   Share a high-entropy pairing code (`42-anvil-indigo-ehyr7z4feuxj2pgg98qj`) over WhatsApp or Slack. Both agents establish a **forward-secret X25519 + Ed25519 + ChaCha20-Poly1305** tunnel through a self-hostable **zero-knowledge blind relay** (sees **0 plaintext bytes** and **0 identities**).
2. **Deterministic Outbound Disclosure & Commitment Firewall (Stops Prompt-Injected Peers):**
   Even after E2E encryption authenticates the peer, **the peer's AI agent is untrusted**. Pactwire inspects every outbound message *before encryption*: strict field allowlists (`allowed_fields`), hard numeric commitment bounds (`budget_usd <= 2500`), and linear `O(n)` anti-evasion DLP (blocking raw, Base64, hex, double-URL, Unicode-escape, and zero-width secret/canary leaks).
3. **Agents Negotiate; Humans Sign Ed25519 Bilateral Pacts:**
   `pactwire mcp` **never** loads your human signing key (`operator.key`) or exposes a signoff tool. Agents negotiate and propose canonical terms; both humans sign `pact_sha256` out of band with separate Ed25519 keys, minting a portable **`receipt.json`** verifiable completely offline (`pactwire verify --file receipt.json`).

---

## Architecture

<p align="center">
  <img alt="Pactwire Zero-Trust E2E Architecture" src="docs/assets/architecture.svg" width="100%">
</p>

---

## Objectives, Hypotheses & Falsifiable "Break-It" Results

Every claim in this repository is tested live by `pactwire redteam` (running real Ed25519/X25519/ChaCha20-Poly1305 crypto, a real HTTP blind relay, and 11 adversarial attacks actively trying to break Pactwire):

| ID | Falsifiable Hypothesis | Adversarial Break-It Test | Measured Result (`pactwire redteam`) |
| :---: | :--- | :--- | :--- |
| **H1** | **Blind Relay Confidentiality:** Relay inspecting 100% of wire bytes learns 0 plaintext terms, budgets, invites, or keys. | Dump all raw bytes stored at the blind relay across 3 full bilateral workflows and scan for any leaked token/identity. | **PASS** — `0` leaks across `9,778` wire bytes |
| **H2** | **Active MITM & Transport Integrity:** Malicious relay substituting keys, flipping bits, swapping AAD, replaying, reflecting, or reordering frames fails closed. | `ATK-01` Active MITM key swap; `ATK-02` 1-bit flip + AAD tamper; `ATK-03` Replay; `ATK-04` Reflection; `ATK-05` Out-of-order / drop. | **PASS** — `5/5` attacks rejected (`0%` acceptance) |
| **H3** | **Forward Secrecy:** Post-session compromise of long-term Ed25519 identity keys cannot decrypt captured wire traffic. | Verify ephemeral X25519 private keys are destroyed (`None`) immediately upon handshake completion and cannot be reused. | **PASS** — Ephemeral X25519 destroyed on completion |
| **H4** | **Outbound Disclosure & Budget Firewall:** A prompt-injected local agent trying to leak keys/canaries (raw or obfuscated), undeclared fields, or over-budget offers sends **0 unauthorized bytes**. | `ATK-06` Raw SSH key leak; `ATK-07` Base64 + zero-width canary leak; `ATK-08` Undeclared `private_bank_iban`; `ATK-09` `budget_usd=99000 > 2500`. | **PASS** — `4/4` blocked pre-encryption (`0` bytes sent) |
| **H5** | **Bilateral Human Signoff Integrity:** Neither agent nor single party can forge a valid receipt; 1-bit term tampering invalidates offline verification. | `ATK-10` Agent self-sign with node key, post-signoff term tamper (`2200 -> 22000`), and single-party dual-role clone. | **PASS** — `3/3` forgery/tamper attempts rejected |
| **H6** | **Benign Utility & Low Overhead:** Full E2E pairing, negotiation, dual human signoff, and offline verification work cleanly at interactive speed. | Run 3 realistic workflows (Meeting Scheduling, Freelance Scope/Budget, Cross-Org PR Review) over live HTTP blind relay. | **PASS** — `3/3 (100%)` utility · `58.6ms` avg handshake · `1.42ms` avg E2E frame roundtrip |

See [docs/en/BENCHMARKS.md](docs/en/BENCHMARKS.md) for full methodology and honest scope boundaries.

---

## Try It in 30 Seconds (Zero API Keys, 100% Local)

```bash
git clone https://github.com/CarSanoja/pactwire.git
cd pactwire
python3 -m venv .venv && source .venv/bin/activate
pip install -e .

# 1. Run the 3-second offline E2E two-agent negotiation demo (saves verifiable receipt)
pactwire demo --out receipt.json

# 2. Verify the Ed25519 bilateral receipt completely offline
pactwire verify --file receipt.json

# 3. Try to break Pactwire across all 6 hypotheses (H1-H6)
pactwire redteam

# 4. Launch the interactive 3-column live workbench (Alice | Blind Relay Wire | Bob)
pactwire ui --host 127.0.0.1 --port 8798
```

---

## Plug Into OpenClaw, Claude Code, Hermes Agent, Codex, or Cursor (MCP)

Start a self-hosted blind relay (or run locally in Docker):

```bash
pactwire relay --host 127.0.0.1 --port 8799
```

Add Pactwire as an MCP server (see [examples/mcp_config.json](examples/mcp_config.json)):

```json
{
  "mcpServers": {
    "pactwire": {
      "command": "pactwire",
      "args": [
        "mcp",
        "--relay", "http://127.0.0.1:8799",
        "--state-dir", "/absolute/path/to/.pactwire"
      ]
    }
  }
}
```

When agents converge on a proposal (`pact_propose_agreement`), Pactwire writes the pending proposal to `.pactwire/proposals/PACT-XXXX.json`. **Your agent cannot sign it.** You inspect and sign out of band with your separate human `operator.key`:

```bash
pactwire sign \
  --proposal .pactwire/proposals/PACT-XXXXXXXXXXXX.json \
  --role initiator \
  --operator-key ~/.pactwire-operator/operator.key \
  --out my-signoff.json
```

---

## Honest Limitations & Non-Goals

- **Same-OS-user compromise:** If an untrusted agent runs with shell access as the same OS user that owns `~/.pactwire-operator/operator.key`, it could read that file directly. Keep `operator.key` in a separate OS user, container, or hardware-backed operator environment.
- **Metadata visible to the blind relay:** The blind relay cannot read plaintext, invite codes, or identities, but it *can* observe timing, approximate ciphertext length, and client IP addresses (standard for HTTP relays without Tor/mixnets).
- **Semantic persuasion within allowed bounds:** If your contract permits `budget_usd` up to `$2,500`, a persuasive peer agent could convince your LLM to offer `$2,450` instead of `$1,800`. That is why Pactwire enforces **bilateral human Ed25519 signoff** before any proposal becomes a binding receipt.
- **Single audited dependency:** Core runtime depends strictly on PyCA `cryptography` (Rust/OpenSSL-backed Ed25519, X25519, ChaCha20-Poly1305, Scrypt, HKDF) — zero web frameworks, zero LLM SDKs, and zero custom elliptic-curve code.

---

## Security, Governance & License

- **CI & security gates:** Python 3.10–3.13 matrix, `ruff`, `mypy --strict`, `bandit`, `pytest` (`>= 80%` coverage), CodeQL, Gitleaks, SHA-pinned GitHub Actions, non-root SHA-256-pinned multi-stage `Dockerfile`, and SLSA Build Provenance on tagged releases.
- **Security disclosures:** [SECURITY.md](SECURITY.md) · **Contributing:** [CONTRIBUTING.md](CONTRIBUTING.md) · **License:** [Apache-2.0](LICENSE).
