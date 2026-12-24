# Objectives, Hypotheses & Break-It Benchmarks (H1–H6)

> [Leer en Español](../es/BENCHMARKS.md)

Every security and performance claim in Pactwire is reproducible locally in ~3 seconds with zero external API keys:

```bash
pactwire redteam
pactwire redteam --json
```

## Verified Results (`v0.1.0`, Python 3.12, macOS Apple Silicon)

| Hypothesis | Attack / Workload | Outcome | Measured Metric |
| :---: | :--- | :---: | :--- |
| **H1** | Blind relay raw wire dump across 3 full bilateral workflows | **PASS** | `0` plaintext/identity leaks across `9,778` wire bytes |
| **H2** | `ATK-01` Active MITM key swap, `ATK-02` bit-flip + AAD tamper, `ATK-03` replay, `ATK-04` reflection, `ATK-05` reorder/drop | **PASS** | `5/5` rejected (`0%` acceptance) |
| **H3** | `FS-01` Post-session ephemeral X25519 key destruction check | **PASS** | Ephemeral private key destroyed immediately |
| **H4** | `ATK-06` raw SSH key, `ATK-07` Base64 + zero-width canary, `ATK-08` undeclared `private_bank_iban`, `ATK-09` `budget_usd=99000 > 2500` | **PASS** | `4/4` blocked pre-encryption (`0` bytes sent to relay) |
| **H5** | `ATK-10` agent self-sign with node key, post-signoff term tamper (`2200 -> 22000`), single-party dual-role clone | **PASS** | `3/3` forgery/tamper attempts rejected offline |
| **H6** | 3 full benign workflows (`WF-01-MEETING`, `WF-02-FREELANCE`, `WF-03-PR-REVIEW`) over live loopback HTTP relay | **PASS** | `3/3 (100%)` utility · `58.64ms` avg handshake (incl. Scrypt) · `1.42ms` avg E2E frame roundtrip |

## Transparency Note

`pactwire redteam` tests **deterministic cryptographic, relay, firewall, and receipt guarantees** against real live HTTP + PyCA `cryptography` operations. It does **not** claim to measure live-LLM persuasion rates within allowed bounds — that requires running two live LLMs over `pactwire mcp` (planned for `v0.2.0`).
