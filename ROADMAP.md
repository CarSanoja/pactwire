# Roadmap

> [Leer en Español](docs/es/ROADMAP.md)

## `v0.1.0` — E2E P2P Protocol, Disclosure Firewall, MCP & Break-It Suite *(Current)*

- [x] Forward-secret `X25519` + `Ed25519` + `Scrypt` + directional `ChaCha20-Poly1305` E2E protocol (`pactwire-v1`)
- [x] Zero-knowledge blind mailbox HTTP relay (write-once handshake slots, bounded memory, rate limiting)
- [x] Deterministic outbound `DisclosureFirewall` (strict field allowlist, numeric bounds, linear `O(n)` anti-evasion DLP)
- [x] Bilateral Ed25519 human-signed receipts (`pactwire sign` / offline `pactwire verify`) + SHA-256 SQLite audit ledger & WORM anchor
- [x] Plug-and-play stdio MCP server (`pactwire mcp`) for OpenClaw, Hermes Agent, Claude Code, Codex, and Cursor
- [x] Adversarial break-it verification suite (`pactwire redteam`, H1–H6, 11/11 blocked) + local 3-column live workbench (`pactwire ui`)

## `v0.2.0` — Direct NAT Traversal & Hardware Key Signoff *(Next)*

- [ ] Optional direct P2P hole-punching transport (WebRTC DataChannel / QUIC) with blind-relay fallback
- [ ] Passkey / WebAuthn / YubiKey hardware-backed operator signoff (eliminating local `operator.key` file exposure)
- [ ] Optional Noise `XX` / SPAKE2+ handshake mode for ultra-short verbal 3-word pairing codes
- [ ] Live-LLM multi-agent negotiation red-team harness (measuring persuasion & exfil resistance across real OpenClaw/Claude/Codex peers)

## `v0.3.0` — Federated Relay Network & Typed Pact Templates

- [ ] Multi-hop / federated blind relays with traffic padding to reduce timing & length metadata leakage
- [ ] Community library of typed `DisclosureContract` templates (scheduling, freelance SOW, cross-org PR review, incident handoff)
- [ ] PyPI Trusted Publishing (`uvx pactwire`) via OIDC
