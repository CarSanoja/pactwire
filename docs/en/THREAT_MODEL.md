# Threat Model & Adversarial Security Analysis (`pactwire-v3`)

> [Leer en Español](../es/THREAT_MODEL.md)

## Adversary Classes Considered (Verified by H1–H10 + 1,000-Case Fuzzer + libFuzzer)

1. **Honest-but-curious blind relay & metadata correlation (H1, H7, H10):** Logs 100% of wire bytes, packet sizes, and client IPs.
   - *Defense:* Opaque `mailbox_id`, ChaCha20-Poly1305 AEAD, fixed power-of-2 bucket padding (`528 B` / `2064 B`), **2-hop X25519 onion routing** separating client IP (entry relay, `0` mailboxes) from mailbox state (exit relay), OR **direct P2P mode** with 0 third-party relay.
2. **Active malicious relay / network MITM / SSRF abuse (H2, H10):** Substitutes keys, flips ciphertext/header/DH bits, replays, reflects, reorders, hijacks slots, or abuses `/v1/forward` for SSRF.
   - *Defense:* Write-once handshake slots (`409`), pairing-key AEAD + Ed25519 handshake signatures, AAD binding of `dh_pub_hex` & `peer_dh_seen_hex`, atomic Double Ratchet rollback, and strict `--allow-forward` allowlist (`403 Forbidden` against IMDS/arbitrary URLs).
3. **Post-session & mid-session RAM state compromise (H3, H7, H8):** Attacker steals `node.key` post-session, steals a future chain key mid-session, OR steals the ENTIRE symmetric state (`root_keys` + `chain_keys`) at Turn 1.
   - *Defense:* `Zeroizing` RAM wipe, handshake ephemeral `X25519` destruction (`FS-01`), per-frame `HKDF` ratchet (`ATK-13`), and **Dual-Directional Asymmetric `X25519` Double Ratchet** self-healing after a single turnaround (`ATK-14`).
4. **Malicious remote peer sending indirect prompt injections (H4):** Tries to leak keys/canaries (raw, Base64/hex/URL/zero-width, or split across 3 turns) or force echoing an attacker IBAN/URL.
   - *Defense:* `UNTRUSTED_REMOTE_PEER` envelope, strict allowlists & numeric bounds, linear-time Thompson NFA/DFA `regex` (0 ReDoS), **32 KiB multi-turn cumulative split-secret detector** (`ATK-11`), and **inbound peer-taint echo guard** (`ATK-12`).
5. **Compromised local agent or same-OS-user key theft (H5, H9):** Agent attempts to self-sign or steal plaintext `operator.key` from disk.
   - *Defense:* `pactwire mcp` never loads operator keys or exposes signing tools; `SignoffQueue` isolates signing into `pactwire sign`; operator keys can live in **Scrypt(`2^15`) encrypted keystores** (`--encrypted`), **macOS Keychain** (`--keychain`), or **hardware Touch ID / Passkey / YubiKey WebAuthn P-256** (`--webauthn`, enforcing hardware `UP`/`UV` flags offline!).

## Honest Remaining Boundaries

- **Global passive traffic analysis:** Even with 2-hop onion routing and power-of-2 bucket padding, an adversary simultaneously wiretapping BOTH entry and exit relays can still correlate packet timing.
- **Semantic persuasion within allowed contract bounds:** If your contract permits `$500–$50,000`, a persuasive peer agent can negotiate `$48,000`; mandatory human review before bilateral Touch ID / Ed25519 signoff remains the final safeguard.
