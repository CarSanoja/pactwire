# Pactwire Protocol Specification (`pactwire-v2`)

> [Leer en Español](../es/PROTOCOL_SPEC.md)

## 1. Cryptographic Primitives (Audited RustCrypto & Dalek · `#![forbid(unsafe_code)]`)

| Primitive | Crate / Algorithm | Purpose |
| --- | --- | --- |
| Memory Hygiene | `zeroize` (`Zeroizing<[u8; 32]>`) | Deterministically wipes key material in RAM on `Drop` |
| Long-term Identity & Human Pact Signoff | `ed25519-dalek` (`Ed25519`) | Distinct `node.key` (transport) vs `operator.key` (human pact signoff) |
| Ephemeral Key Exchange | `x25519-dalek` (`X25519`) | Per-session forward secrecy; `Option<StaticSecret>` consumed & zeroized on completion |
| Invite Stretching | `scrypt` (`log_n=14, r=8, p=1`) | Derives 32-byte handshake AEAD key `K_pair` from `~116-bit` invite code |
| Key, Mailbox & Ratchet Derivation | `hkdf` + `sha2` (`HKDF-SHA256`) | Opaque 16-byte `mailbox_id`, directional root chain keys, per-frame ratchet, 4-word SAS |
| Authenticated Encryption | `chacha20poly1305` | Handshake bundle AEAD & ratcheted directional transport frames |
| Constant-Time Comparisons | `subtle` | Side-channel-resistant digest & public-key checks |

## 2. Invite & Mailbox Opacity

An invite code has format `<2-digit>-<word1>-<word2>-<20-char-base32>` (~116 bits CSPRNG entropy):

- `mailbox_id = HKDF-SHA256(invite_code, salt="pactwire-v2-mailbox", info="mailbox-id", len=16).hex()`
- `K_pair = Scrypt(invite_code, salt="pactwire-v2-pair|" + mailbox_id, log_n=14, r=8, p=1, len=32)`

The blind relay ONLY observes `mailbox_id` and NEVER learns the invite code or `K_pair`.

## 3. Authenticated Ephemeral Handshake

Each peer (`role in {"initiator", "responder"}`):
1. Generates a fresh ephemeral `X25519` keypair `(eph_priv, eph_pub)`.
2. Signs `pactwire-v2|hs-sig|<role>|<mailbox_id>|<eph_pub_hex>|<manifest_sha256>` with `node.key` (`Ed25519`).
3. Encrypts `{role, identity_pub_hex, ephemeral_pub_hex, manifest_sha256, signature_hex}` with `ChaCha20-Poly1305(K_pair)`, role-unique nonce (`"PWHS" || uint64_be(role_tag)`), and `AAD = "pactwire-v2|hs|" + mailbox_id + "|" + role`.
4. Relay enforces **write-once handshake slots** (`409 Conflict` blocks third-party slot hijacking).
5. After decrypting and verifying the peer's bundle and `Ed25519` signature:
   - Computes `dh_shared = X25519(my_eph_priv, peer_eph_pub)` (rejects all-zero low-order output).
   - Computes `transcript_hash = SHA-256("pactwire-v2|tx|..." + both eph pubs + both id pubs + both manifest hashes)`.
   - Derives directional root chain keys `chain_init_to_resp` (32B), `chain_resp_to_init` (32B), and `sas_bytes` (32B -> 4-word SAS) via `HKDF-SHA256(dh_shared || K_pair, salt=transcript_hash)`.
   - Consumes and deterministically zeroizes `my_eph_priv` (`Option::take()` + `ZeroizeOnDrop`).

## 4. Per-Frame HKDF Chain Ratchet & Power-of-2 Bucket Padding (`pactwire-v2`)

Every transport frame advances a one-way symmetric `HKDF-SHA256` ratchet and pads plaintext into fixed buckets before encryption:

- **Direction:** `1` (`initiator -> responder`), `2` (`responder -> initiator`).
- **Per-Frame Ratchet Step:** `(frame_key_i, next_chain_key) = HKDF-SHA256(chain_key, salt=transcript_hash, info="pactwire-v2|ratchet|<dir>|<seq>", len=64)`.
  - Past `frame_key_i` is wiped immediately after use (`Zeroizing<[u8; 32]>`).
  - Compromising a future `chain_key` cannot decrypt any previously captured frame (**H7 / `ATK-13`**).
  - Receiver advances `recv_chain_key` and `expected_recv_seq` **only after** AEAD verification, padding validation, and JSON parsing all succeed (preventing forged-packet ratchet desynchronization).
- **Fixed Power-of-2 Bucket Padding:**
  - Format: `uint32_be(raw_len) || raw_json_bytes || 0x00 * pad_len` padded to the smallest bucket in `[512, 2048, 8192, 32768, 131072]` bytes.
  - On the wire, a 22-byte message and a 400-byte message produce an **identical `528 B`** ciphertext (`512 B` bucket + `16 B` Poly1305 tag), eliminating payload-length leakage to the blind relay (**H7 / `PAD-01`**).
- **Nonce & AAD:** `nonce = uint32_be(direction) || uint64_be(seq)` (`seq >= 1` strictly monotonic); `AAD = "pactwire-v2|<session_id>|<direction>|<seq>|<frame_type>"`.

## 5. Out-of-Band Bilateral Human-Signed Receipt

- `terms_sha256 = SHA-256(canonical_json(terms))`
- `pact_sha256 = SHA-256("pactwire-v2|pact|<pact_id>|<session_id>|<transcript_hash>|<terms_sha256>")`
- Agent writes pending proposals into `<state_dir>/signoff_queue.sqlite3` (SQLite WAL) without ever touching `operator.key`.
- Human signs `"pactwire-v2|signoff|<pact_sha256>|<signer_role>"` out-of-band via `pactwire sign --state-dir <dir> --pact-id <id> --operator-key <path>`.
- Running MCP or CLI sessions (`pact_await_signoff`) pick up the signoff automatically, exchange encrypted `SIGNOFF` frames E2E, enforce **4-way key separation** (`initiator_op != responder_op`, neither equals either `node.key`), and seal an offline-verifiable `receipt.json` (`pactwire verify --file receipt.json`).
