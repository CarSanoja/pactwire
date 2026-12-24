# Pactwire Protocol Specification (`pactwire-v1`)

> [Leer en Español](../es/PROTOCOL_SPEC.md)

## 1. Cryptographic Primitives (PyCA `cryptography` Only)

| Primitive | Algorithm | Purpose |
| --- | --- | --- |
| Long-term Identity & Human Pact Signoff | `Ed25519` | Distinct `node.key` (transport) vs `operator.key` (human pact signoff) |
| Ephemeral Key Exchange | `X25519` | Per-session forward secrecy; private key destroyed immediately on completion |
| Invite Stretching | `Scrypt(n=2^14, r=8, p=1)` | Derives 32-byte handshake AEAD key `K_pair` from `>= 116-bit` invite code |
| Key & Mailbox Derivation | `HKDF-SHA256` | Opaque 16-byte `mailbox_id`, directional session keys, 4-word SAS fingerprint |
| Authenticated Encryption | `ChaCha20-Poly1305` | Handshake bundle encryption & directional transport frames |

## 2. Invite & Mailbox Opacity

An invite code has format `<2-digit>-<word1>-<word2>-<20-char-base32>` (~116 bits CSPRNG entropy):

- `mailbox_id = HKDF-SHA256(invite_code, salt="pactwire-v1-mailbox", info="mailbox-id", len=16).hex()`
- `K_pair = Scrypt(invite_code, salt="pactwire-v1-pair|" + mailbox_id, n=2^14, r=8, p=1, len=32)`

The blind relay ONLY observes `mailbox_id` and NEVER learns the invite code or `K_pair`.

## 3. Authenticated Ephemeral Handshake

Each peer (`role in {"initiator", "responder"}`):
1. Generates fresh ephemeral `X25519` keypair `(eph_priv, eph_pub)`.
2. Signs `pactwire-v1|hs-sig|<role>|<mailbox_id>|<eph_pub_hex>|<manifest_sha256>` with `node.key` (`Ed25519`).
3. Encrypts `{role, identity_pub_hex, ephemeral_pub_hex, manifest_sha256, signature_hex}` with `ChaCha20-Poly1305(K_pair)`, role-unique nonce (`"PWHS" || role_tag`), and `AAD = "pactwire-v1|hs|" + mailbox_id + "|" + role`.
4. After decrypting and verifying the peer's bundle and `Ed25519` signature:
   - Computes `dh_shared = X25519(my_eph_priv, peer_eph_pub)` (rejects all-zero output).
   - Computes `transcript_hash = SHA-256("pactwire-v1|tx|..." + both eph pubs + both id pubs + both manifest hashes)`.
   - Derives `key_init_to_resp` (32B), `key_resp_to_init` (32B), and `sas_bytes` (32B -> 4-word SAS) via `HKDF-SHA256(dh_shared || K_pair, salt=transcript_hash)`.
   - Destroys `my_eph_priv` (`None`).

## 4. Directional AEAD Transport Framing

- Direction `1` (`initiator -> responder`), Direction `2` (`responder -> initiator`).
- Nonce: `uint32_be(direction) || uint64_be(seq)` (strictly monotonic `seq >= 1`, impossible to repeat).
- AAD: `"pactwire-v1|<session_id>|<direction>|<seq>|<frame_type>"`.
- Receiver enforces `envelope.direction == expected_recv_dir` and `envelope.seq == expected_recv_seq` before decrypting and verifying the 128-bit Poly1305 tag.

## 5. Bilateral Human-Signed Receipt

- `terms_sha256 = SHA-256(canonical_json(terms))`
- `pact_sha256 = SHA-256("pactwire-v1|pact|<pact_id>|<session_id>|<transcript_hash>|<terms_sha256>")`
- Each human signs `"pactwire-v1|signoff|<pact_sha256>|<signer_role>"` with a distinct `Ed25519` `operator.key` (`initiator_pub != responder_pub`, `operator_pub != node_pub`).
- Verified completely offline by `pactwire verify --file receipt.json`.
