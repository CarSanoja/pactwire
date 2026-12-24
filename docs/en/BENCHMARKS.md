# Objectives, Hypotheses & Break-It Benchmarks (H1–H10)

> [Leer en Español](../es/BENCHMARKS.md)

Every cryptographic, transport, firewall, and hardware-signoff claim in Pactwire is reproducible locally in ~3.9 seconds with zero external API keys:

```bash
pactwire redteam
pactwire redteam --json
cargo test --test fuzz_protocol
```

## Verified Results (`v0.3.0` Single-Binary Rust Release · `4.2 MB` · `#![forbid(unsafe_code)]` · macOS Apple Silicon)

| Hypothesis | Adversarial Attack / Workload | Outcome | Measured Metric (`./target/release/pactwire redteam`) |
| :---: | :--- | :---: | :--- |
| **H1** | Blind relay raw wire dump across 3 full bilateral workflows | **PASS** | `0` plaintext, identity, SAS, or invite leaks across `22,763` raw wire bytes |
| **H2** | `ATK-01` Active MITM / wrong-invite swap; `ATK-02` bit-flip + AAD tamper; `ATK-03` replay; `ATK-04` reflection + 3rd-party relay hijack (`409`); `ATK-05` reorder | **PASS** | `5/5` rejected (`0%` acceptance) |
| **H3** | `FS-01` Post-session ephemeral `X25519` key destruction & `zeroize` wipe | **PASS** | `1/1` proven — ephemeral keys consumed & zeroized on `complete()` |
| **H4** | `ATK-06` PEM key; `ATK-07` Base64 + zero-width canary; `ATK-08` undeclared field; `ATK-09` numeric overflow + string smuggling; `ATK-11` 3-turn interleaved split canary; `ATK-12` peer-taint IBAN echo | **PASS** | `6/6` blocked pre-encryption (`0` bytes sent to relay) |
| **H5** | `ATK-10` agent self-sign with `node.key` + MCP `SIGNOFF` spoof; `ATK-10b` single-operator dual-role clone; `ATK-10c` post-signoff 1-bit term tamper (`2200 -> 22000`) | **PASS** | `3/3` forgery & tamper attempts rejected offline |
| **H6** | 3 full benign workflows (`SCHEDULING`, `FREELANCE-SOW`, `PR-REVIEW`) over live `tokio`/`axum` relay + OOB SQLite `SignoffQueue` + `synchronous=FULL` audit ledger | **PASS** | `3/3 (100%)` utility · `212.18ms` avg bilateral handshake · `4.24ms` avg Double-Ratcheted + padded + audited frame |
| **H7** | `ATK-13` Compromise of future HKDF chain key attempting to decrypt frame #1; `PAD-01` wire ciphertext lengths across 12 live variable-length frames | **PASS** | `2/2` proven — future chain key fails AEAD; 12/12 wire frames exact `528B`/`2064B` power-of-2 buckets |
| **H8** | `ATK-14` Steal ALL symmetric state (`root_keys` + `chain_keys`) at Turn 1 and attempt to decrypt Turn 3 after DH turnaround; `ATK-14b` tampered `dh_pub_hex` + simultaneous crossing frames | **PASS** | `2/2` proven — asymmetric `X25519` Double Ratchet self-heals (`epochs=3`), crossing frames decrypt with 0 desyncs |
| **H9** | `ATK-15` `Scrypt(2^15)` encrypted keystore wrong passphrase & zero seed bytes on disk; `ATK-16` offline W3C WebAuthn P-256 (`ES256`) hybrid receipt + `UP=0` / bad `rpIdHash` / 1-bit DER flip | **PASS** | `2/2` proven — hardware WebAuthn `ES256` verified offline; all forged/tampered assertions & wrong passphrases rejected |
| **H10** | `ATK-17` Live 2-hop `X25519` onion blind relay + SSRF to `169.254.169.254`; `P2P-01` direct peer transport with automatic blind-relay fallback | **PASS** | `2/2` proven — `0` mailboxes/bytes stored on entry relay, `403` SSRF block, direct P2P & NAT fallback verified |

## Fuzzing Suite (`tests/fuzz_protocol.rs` + `fuzz/fuzz_targets/`)

- **Deterministic CI Fuzzer (`tests/fuzz_protocol.rs`):** **`1,000/1,000` seeded adversarial mutations** (`seed = 0x5041_4354_5749_5245`) across handshake/padding (`150`), Double Ratchet DH/crossing frames (`250`), multi-turn DLP firewall (`250`), WebAuthn P-256 + Scrypt keystore (`200`), and blind relay + hybrid offline receipts (`150`) — passing in `4.62s` with **0 panics, 0 ratchet desyncs, 0 bypasses**.
- **Coverage-Guided Continuous Fuzzing (`fuzz/`):** 4 `cargo-fuzz`/libFuzzer targets (`fuzz_handshake`, `fuzz_ratchet_frame`, `fuzz_firewall`, `fuzz_receipt_webauthn`) wired into `.github/workflows/fuzz.yml`.

## Release Artifact Metrics

| Metric | Measured Value (`v0.3.0`) |
| :--- | :--- |
| Stripped release binary (`target/release/pactwire`) | **`4.2 MB`** (`4,388,752` bytes — single standalone executable, `0` runtime deps) |
| Unsafe Rust blocks (`#![forbid(unsafe_code)]`) | **`0`** across `src/` and `fuzz/` |
| Full H1–H10 live suite wall-clock runtime | **`3.94 s`** (`23/23` attacks & proofs verified) |
