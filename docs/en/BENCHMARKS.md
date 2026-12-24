# Objectives, Hypotheses & Break-It Benchmarks (H1–H7)

> [Leer en Español](../es/BENCHMARKS.md)

Every security, protocol, and performance claim in Pactwire is reproducible locally in ~2.2 seconds with zero external API keys:

```bash
pactwire redteam
pactwire redteam --json
cargo test --test fuzz_protocol
```

## Verified Results (`v0.2.0` Single-Binary Rust Release · `4.0 MB` · `#![forbid(unsafe_code)]` · macOS Apple Silicon)

| Hypothesis | Adversarial Attack / Workload | Outcome | Measured Metric (`./target/release/pactwire redteam`) |
| :---: | :--- | :---: | :--- |
| **H1** | Blind relay raw wire dump across 3 full bilateral workflows | **PASS** | `0` plaintext, identity, SAS, or invite leaks across `20,075` raw wire bytes |
| **H2** | `ATK-01` Active MITM / wrong-invite swap; `ATK-02` bit-flip + AAD tamper; `ATK-03` replay; `ATK-04` reflection + 3rd-party relay hijack (`409`); `ATK-05` reorder | **PASS** | `5/5` rejected (`0%` acceptance) |
| **H3** | `FS-01` Post-session ephemeral `X25519` key destruction & `zeroize` wipe | **PASS** | `1/1` proven — ephemeral keys consumed & zeroized on `complete()` |
| **H4** | `ATK-06` PEM key; `ATK-07` Base64 + zero-width canary; `ATK-08` undeclared field; `ATK-09` numeric overflow + string smuggling; `ATK-11` **3-turn interleaved split canary**; `ATK-12` **peer-taint IBAN echo into protected field** | **PASS** | `6/6` blocked pre-encryption (`0` bytes sent to relay) |
| **H5** | `ATK-10` agent self-sign with `node.key` + MCP `SIGNOFF` spoof; `ATK-10b` single-operator dual-role clone; `ATK-10c` post-signoff 1-bit term tamper (`2200 -> 22000`) | **PASS** | `3/3` forgery & tamper attempts rejected offline |
| **H6** | 3 complete benign workflows (`WF-01-SCHEDULING`, `WF-02-FREELANCE-SOW`, `WF-03-PR-REVIEW`) with live `tokio`/`axum` relay, OOB SQLite `SignoffQueue` bilateral signoff, and `synchronous=FULL` audit ledger | **PASS** | `3/3 (100%)` utility · `163.03ms` avg full bilateral handshake (incl. 2× Scrypt + HTTP + WAL fsync) · `4.79ms` avg ratcheted+padded+audited frame roundtrip |
| **H7** | `ATK-13` Compromise of future HKDF chain key attempting to decrypt past frame #1; `PAD-01` wire ciphertext length audit across 12 live variable-length frames | **PASS** | `2/2` proven — future chain key fails AEAD on frame #1; 12/12 wire frames exact power-of-2 bucket + 16B tag (`528B` / `2064B`) |

## Deterministic Protocol & Crypto Fuzzer (`tests/fuzz_protocol.rs`)

- **550 reproducible seeded mutations** (`seed = 0x5041_4354_5749_5245`) across `HandshakePeer`, ratcheted/padded `EncryptedChannel`, multi-turn `DisclosureFirewall` (JSON nesting bombs, random zero-width/Base64/hex/split-turn/peer-taint), `BlindRelayStore`, and offline `verify_receipt()`.
- **Measured result:** `550/550` passed (`0` panics, `0` ratchet desyncs after failed adversarial decrypts, `0` bypasses) in `1.73s`.

## Release Artifact Metrics

| Metric | Measured Value (`v0.2.0`) |
| :--- | :--- |
| Stripped release binary (`target/release/pactwire`) | **`4.0 MB`** (`4,203,936` bytes — includes bundled SQLite 3, `tokio`, `axum`, `reqwest`+`rustls`, RustCrypto/Dalek, MCP, CLI, UI) |
| External runtime dependencies | **`0`** (single standalone executable) |
| Unsafe Rust blocks (`#![forbid(unsafe_code)]`) | **`0`** |
| Full H1–H7 live suite wall-clock runtime | **`2.20 s`** (`17/17` attacks blocked) |

## Transparency Note

`pactwire redteam` measures **deterministic cryptographic, relay, multi-turn firewall, OOB signoff, and receipt invariants** against live loopback `tokio`/`axum` + RustCrypto + SQLite WAL operations. It does **not** claim to eliminate semantic persuasion within your contract's allowed numeric bounds — human inspection before bilateral Ed25519 signoff remains the final approval boundary.
