# Pactwire Protocol Specification (`pactwire-v3`)

> [Leer en Español](../es/PROTOCOL_SPEC.md)

## 1. Cryptographic Primitives (Audited RustCrypto & Dalek · `#![forbid(unsafe_code)]`)

| Primitive | Crate / Algorithm | Purpose |
| --- | --- | --- |
| Memory Hygiene | `zeroize` (`Zeroizing<[u8; 32]>`) | Deterministically wipes all secret keys in RAM on `Drop` |
| Long-Term Node Identity & Software Signoff | `ed25519-dalek` (`Ed25519`) | Distinct `node.key` (transport) vs encrypted/Keychain `operator.key` |
| Hardware Passkey / FIDO2 Signoff | `p256` (`ECDSA-P256-SHA256` / W3C WebAuthn `ES256`) | Offline-verified hardware Touch ID / Passkey / YubiKey signoff (`UP`/`UV`, `rpIdHash`, `challenge`) |
| Ephemeral Key Exchange & Double Ratchet | `x25519-dalek` (`X25519`) | Handshake forward secrecy (`FS-01`) + Dual-Directional X25519 Double Ratchet (`H8`) + 2-hop onion routing (`H10`) |
| Invite & Keystore Stretching | `scrypt` (`log_n=14` pairing / `log_n=15` keystore) | Derives `K_pair` from `~116-bit` invite code and wraps `operator.key.enc` |
| Key, Mailbox & Ratchet Derivation | `hkdf` + `sha2` (`HKDF-SHA256`) | Opaque 16-byte `mailbox_id`, directional root keys, per-frame chain ratchet, 4-word SAS |
| Authenticated Encryption | `chacha20poly1305` | Handshake AEAD, ratcheted transport frames, onion hops, and encrypted keystore |
| Constant-Time Comparisons | `subtle` | Side-channel-resistant digest, challenge, and key comparisons |

## 2. Dual-Directional X25519 Double Ratchet & Bucket Padding (`pactwire-v3`)

1. **Handshake (`X25519` + `Ed25519` + `Scrypt`):** Each peer exchanges a single-use handshake `ephemeral_pub_hex` (consumed & zeroized immediately -> **H3**) AND an initial `ratchet_pub_hex`, both signed under `node.key`. Master HKDF expands 160 bytes into independent directional root keys (`root_init_to_resp`, `root_resp_to_init`), initial chain keys, and the 4-word SAS phrase.
2. **Asymmetric X25519 DH Ratchet (Post-Compromise Self-Healing — H8):**
   - On every direction turnaround, the sender generates a fresh `X25519` keypair, computes `dh_out = X25519(new_local_priv, peer_latest_pub)`, mixes it into its directional root key via `KDF_RK(root_key, dh_out)` (`HKDF-SHA256`), and binds both `dh_pub_hex` and `peer_dh_seen_hex` into the AEAD AAD.
   - A 1-slot grace window (`prev_dh_local`) allows simultaneous crossing frames (full-duplex async MCP/OOB signoffs) without root-key forks and zeroizes the old DH private key the moment the peer acknowledges the new epoch.
   - Receiver computes tentative DH + symmetric ratchet steps and mutates state **atomically only after** AEAD MAC, bucket padding, and JSON validation all succeed (failed probes never desync the ratchet).
3. **Symmetric Per-Frame HKDF Chain & Fixed Bucket Padding (`H7`):**
   - Every frame advances `(frame_key_i, next_chain) = HKDF-SHA256(chain_key, salt=transcript_hash, info="pactwire-v3|ratchet|<dir>|<seq>")` and pads plaintext (`uint32_be(len) || raw || 0x00*pad`) into `[512, 2048, 8192, 32768, 131072]` byte buckets (`528 B` / `2064 B` on the wire).

## 3. 2-Hop X25519 Onion Routing & Direct P2P Transport (`H10`)

- **2-Hop Onion Relay (`POST /v1/forward`):** Each relay advertises an ephemeral X25519 `onion_pub_hex` on `/healthz`. Clients with `--entry-relay` seal each relay API call under a fresh single-use X25519 key to the entry relay, which forwards blindly only to explicitly `--allow-forward` exit relays (`403 Forbidden` anti-SSRF guard) while storing `0` mailboxes and `0` frames.
- **Direct P2P + Fallback:** Initiator can bind a direct listener (`--direct-bind`) with zero third-party relay; Responder (`--direct-url`) probes direct reachability and transparently falls back to `--relay` behind symmetric NAT.

## 4. Hardware-Backed Bilateral Signoff & Offline Receipts (`H5` & `H9`)

- Supports `ed25519` (passphrase-encrypted `Scrypt(2^15)` `operator.key.enc` or macOS Keychain `--keychain`) AND **`webauthn-es256`** (W3C WebAuthn P-256 Touch ID / Passkey / YubiKey via `pactwire sign --webauthn`).
- `pactwire verify --file receipt.json` verifies **100% offline**: 4-way key separation, canonical `terms_sha256` & `pact_sha256`, `Ed25519` or full W3C WebAuthn (`rpIdHash`, `UP`/`UV` flags, `clientDataJSON.challenge`, `ECDSA-P256-SHA256`), and `receipt_sha256`.
