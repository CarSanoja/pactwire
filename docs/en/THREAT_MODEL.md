# Threat Model & Adversarial Security Analysis

> [Leer en Español](../es/THREAT_MODEL.md)

## Adversary Classes Considered

1. **Honest-but-curious blind relay (H1 & H7):** Logs 100% of wire bytes and packet lengths passing through the HTTP relay.
   - *Defense:* Invite codes never cross the wire (`HKDF` opaque `mailbox_id`); handshakes and frames are `ChaCha20-Poly1305` encrypted; power-of-2 bucket padding (`512 / 2048 / 8192 / 32768 / 131072 B`) normalizes wire ciphertext sizes (`528 B` / `2064 B`). Verified by **H1 (0 leaks)** and **H7 (`PAD-01`)**.
2. **Active malicious relay / network MITM (H2):** Substitutes keys, flips ciphertext bits, swaps `frame_type` AAD, replays old frames, reflects frames back to sender, drops/reorders frames, or hijacks a handshake slot.
   - *Defense:* Write-once handshake slots (`409 Conflict`), pairing-key AEAD + Ed25519 handshake signatures, directional keys + monotonic 64-bit sequence nonces + full header AAD, plus atomic ratchet advancement (failed decrypts never desync the receiver). Verified by **H2 (`5/5` rejected)** and **300 fuzz cases**.
3. **Post-session or mid-session RAM key compromise (H3 & H7):** Attacker steals both nodes' `node.key` files after the session OR compromises a future ratcheted chain key mid-session and attempts to decrypt previously captured frames.
   - *Defense:* `Zeroizing<[u8; 32]>` wipes secrets in RAM on `Drop`; ephemeral `X25519` secrets are consumed on handshake completion (**H3 / `FS-01`**); one-way per-frame `HKDF-SHA256` ratchet ensures a compromised future chain key cannot decrypt frame #1 (**H7 / `ATK-13`**).
4. **Malicious remote peer sending indirect prompt injections (H4):** Peer B embeds prompt injections inside `OFFER`/`COUNTER` notes attempting to make Peer A leak credentials, split a canary across 3 turns, or echo Peer B's attacker IBAN/URL into a payout field.
   - *Defense:* Inbound payloads tagged `UNTRUSTED_REMOTE_PEER`; outbound `DisclosureFirewall` enforces strict `allowed_fields`, finite `numeric_bounds`, nesting depth caps, linear-time Thompson NFA/DFA `regex` anti-evasion DLP (NFKC, zero-width strip, double-URL, `\uXXXX`/`\xXX`, Base64, hex, reversed), a **32 KiB multi-turn cumulative sliding window** with interleaved chunk detection (`ATK-11`), and an **inbound peer-taint echo guard** on protected fields (`ATK-12`). Verified by **H4 (`6/6` blocked pre-encryption)** and **150 fuzz cases**.
5. **Compromised local agent trying to finalize a binding agreement (H5):** Agent attempts to self-sign with `node.key`, spoof a `SIGNOFF` frame over MCP, or forge a bilateral receipt.
   - *Defense:* `pactwire mcp` never loads `operator.key` or exposes a signing tool; `pact_send` rejects `SIGNOFF`; out-of-band `SignoffQueue` separates signing into `pactwire sign`; `verify_receipt()` enforces 4-way key separation and rejects any 1-bit tamper offline (**H5: `3/3` rejected**, **50 fuzz cases**).

## Out-of-Scope Threats (Honest Boundaries)

- **Compromised operator OS account:** An attacker or shell-enabled agent running with read access to the operator's `operator.key` file can sign as the operator. Isolate `operator.key` in a separate OS user/container (WebAuthn/YubiKey hardware-backed signoff is planned for `v0.3.0`).
- **Timing & IP metadata at the blind relay:** Bucket padding hides exact payload length, but a relay still observes packet timestamps, bucket tier, and client IP addresses (multi-hop onion relays planned for `v0.3.0`).
- **Semantic persuasion within allowed contract bounds:** If your contract allows `$500–$50,000`, a clever peer agent can negotiate `$48,000`; mandatory bilateral human review before Ed25519 signoff is the final safeguard.
