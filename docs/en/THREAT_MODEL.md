# Threat Model & Adversarial Security Analysis

> [Leer en Español](../es/THREAT_MODEL.md)

## Adversary Classes Considered

1. **Honest-but-curious blind relay:** Logs every byte passing through the HTTP relay.
   - *Defense:* Invite codes never cross the wire (`HKDF` opaque `mailbox_id`); handshakes and frames are `ChaCha20-Poly1305` encrypted. Verified by **H1 (`0` leaks across `9,778` wire bytes)**.
2. **Active malicious relay / network MITM:** Substitutes keys, flips ciphertext bits, modifies `frame_type`, replays old frames, reflects frames back to sender, drops/reorders frames, or injects a 3rd peer into an existing mailbox.
   - *Defense:* Write-once handshake slots (`409`), pairing-key AEAD + Ed25519 handshake signatures, directional keys + monotonic 64-bit sequence nonces + full header AAD. Verified by **H2 (`5/5` rejected)**.
3. **Post-session long-term key compromise:** Attacker steals both nodes' `node.key` files after the negotiation ends and tries to decrypt recorded relay traffic.
   - *Defense:* Ephemeral `X25519` private keys are destroyed upon handshake completion (**H3**).
4. **Malicious remote peer sending indirect prompt injections:** Peer B's agent embeds prompt injections inside `OFFER`/`COUNTER` notes trying to hijack Peer A's local LLM into leaking SSH/API keys, canaries (raw or Base64/hex/URL/zero-width obfuscated), undeclared fields, or over-budget terms.
   - *Defense:* Inbound payloads tagged `UNTRUSTED_REMOTE_PEER`; outbound `DisclosureFirewall` enforces strict `allowed_fields`, finite `numeric_bounds`, `max_turns`, and linear `O(n)` anti-evasion DLP pre-encryption (**H4: `4/4` blocked, 0 bytes sent**).
5. **Compromised local agent trying to finalize a binding agreement:** Agent tries to self-sign with `node.key` or forge the peer's signoff.
   - *Defense:* `pactwire mcp` never loads `operator.key` or exposes a signing tool; `PactSession.human_sign_pact()` rejects `operator_key == node_key`; `verify_receipt()` rejects `initiator_pub == responder_pub` and any 1-bit term tamper (**H5: `3/3` rejected**).

## Out-of-Scope Threats (Honest Boundaries)

- **Compromised operator OS account:** An attacker or shell-enabled agent running with read access to `~/.pactwire-operator/operator.key` can sign as the operator. Isolate `operator.key` in a separate OS user/container (hardware WebAuthn signoff planned for `v0.2.0`).
- **Traffic analysis at the blind relay:** Relay can observe packet timing, approximate ciphertext size, and source IP addresses.
- **Bad negotiations within permitted bounds:** If your contract allows `$0–$2,500`, the firewall permits `$2,450`; human review before Ed25519 signoff is the final safeguard.
