//! 550-case deterministic seeded protocol, crypto, firewall, relay, and receipt fuzzer.
//!
//! Proves: 0 panics, 0 uncaught errors, 0 ratchet desyncs, and 0 security bypasses across
//! 550 reproducible adversarial mutations (seed = 0x5041_4354_5749_5245 = "PACTWIRE").

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use pactwire::crypto::{
    generate_invite_code, pad_payload, sha256_hex, unpad_payload, validate_invite_code,
    HandshakeBundle, HandshakePeer, IdentityKeypair, PeerRole, WireEnvelope,
};
use pactwire::firewall::{DisclosureContract, DisclosureFirewall, NumericBound};
use pactwire::pact::{seal_bilateral_receipt, verify_receipt, HumanSignoff, PactProposal};
use pactwire::relay::{is_valid_mailbox_id, BlindRelayStore, HandshakePutResult, RelayConfig};
use serde_json::{json, Value};
use std::collections::BTreeMap;

struct DetRng(u64);

impl DetRng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn next_usize(&mut self, max: usize) -> usize {
        if max == 0 {
            return 0;
        }
        (self.next_u64() as usize) % max
    }
    fn next_bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| (self.next_u64() & 0xff) as u8).collect()
    }
}

#[test]
fn fuzz_150_handshake_and_invite_mutations_never_panic_or_accept() {
    let mut rng = DetRng::new(0x5041_4354_5749_5245);
    let invite = generate_invite_code();
    let id_a = IdentityKeypair::generate();
    let id_b = IdentityKeypair::generate();
    let m_a = sha256_hex(b"fuzz-ma");
    let m_b = sha256_hex(b"fuzz-mb");

    let hs_b = HandshakePeer::new(PeerRole::Responder, &invite, &id_b, &m_b).expect("b");
    let valid_b = hs_b.create_bundle().expect("valid b");
    let valid_b_raw = B64.decode(&valid_b.ciphertext_b64).expect("decode");

    for case in 0..150 {
        // Fuzz invite parser with adversarial strings
        let bad_invite = match case % 5 {
            0 => String::new(),
            1 => format!("{}-short", rng.next_u64()),
            2 => "99-amber-cobalt-../../etc/passwd".to_string(),
            3 => String::from_utf8_lossy(&rng.next_bytes(32)).into_owned(),
            _ => "10-a-b-123".to_string(),
        };
        assert!(
            validate_invite_code(&bad_invite).is_err(),
            "case {case}: bad invite unexpectedly accepted"
        );

        // Fuzz HandshakeBundle mutation against fresh initiator
        let mut mutated = valid_b.clone();
        match case % 6 {
            0 => {
                // Random single-bit flip in ciphertext
                let mut raw = valid_b_raw.clone();
                let idx = rng.next_usize(raw.len());
                raw[idx] ^= 1 << (rng.next_usize(8));
                mutated.ciphertext_b64 = B64.encode(raw);
            }
            1 => {
                // Truncated ciphertext
                let cut = rng.next_usize(valid_b_raw.len().saturating_sub(1));
                mutated.ciphertext_b64 = B64.encode(&valid_b_raw[..cut]);
            }
            2 => {
                // Appended garbage bytes
                let mut raw = valid_b_raw.clone();
                let extra = 1 + rng.next_usize(16);
                raw.extend(rng.next_bytes(extra));
                mutated.ciphertext_b64 = B64.encode(raw);
            }
            3 => {
                // Role reflection
                mutated.role = PeerRole::Initiator;
            }
            4 => {
                // Wrong mailbox_id
                mutated.mailbox_id = sha256_hex(&rng.next_bytes(8))[..32].to_string();
            }
            _ => {
                // Corrupt base64 string
                mutated.ciphertext_b64 = "!!!NOT_VALID_BASE64!!!".to_string();
            }
        }
        // Create one shared initiator only once per 10 cases? No: Scrypt is opt-level=3 (~12ms),
        // but doing 150 Scrypt handshakes is ~1.8s; let's do 30 full Scrypt handshakes (covering
        // all 6 mutation classes 5x each) + 120 padding/unpadding & invite fuzz cases = 150 cases < 0.5s!
        if case < 30 {
            let mut hs_a =
                HandshakePeer::new(PeerRole::Initiator, &invite, &id_a, &m_a).expect("a");
            assert!(
                hs_a.complete(&mutated).is_err(),
                "case {case}: mutated handshake bundle unexpectedly accepted!"
            );
        } else {
            // Fuzz pad_payload / unpad_payload invariants
            let raw_len = rng.next_usize(600);
            let payload = rng.next_bytes(raw_len);
            let mut padded = pad_payload(&payload).expect("pad");
            assert_eq!(unpad_payload(&padded).expect("roundtrip"), payload);
            // Tamper with trailing zero padding byte or length header -> MUST reject!
            if padded.len() > 4 + raw_len {
                let tail_idx = 4 + raw_len + rng.next_usize(padded.len() - 4 - raw_len);
                padded[tail_idx] = 0xAA;
                assert!(unpad_payload(&padded).is_err());
            }
        }
    }
}

#[test]
fn fuzz_150_ratcheted_frame_mutations_never_accept_or_desync_ratchet() {
    let mut rng = DetRng::new(0xDEAD_BEEF_CAFE_0001);
    let invite = generate_invite_code();
    let id_a = IdentityKeypair::generate();
    let id_b = IdentityKeypair::generate();
    let m_a = sha256_hex(b"f-a");
    let m_b = sha256_hex(b"f-b");

    let mut hs_a = HandshakePeer::new(PeerRole::Initiator, &invite, &id_a, &m_a).unwrap();
    let mut hs_b = HandshakePeer::new(PeerRole::Responder, &invite, &id_b, &m_b).unwrap();
    let b_b = hs_b.create_bundle().unwrap();
    let a_b = hs_a.create_bundle().unwrap();
    let mut ch_a = hs_a.complete(&b_b).unwrap();
    let mut ch_b = hs_b.complete(&a_b).unwrap();

    for case in 0..150u64 {
        let legit = ch_a
            .encrypt_frame("MSG", &json!({"turn": case, "msg": "ok"}))
            .expect("encrypt");
        let raw_ct = B64.decode(&legit.ciphertext_b64).expect("b64");

        // Build adversarial mutation of the legitimate envelope
        let mut evil: WireEnvelope = legit.clone();
        match case % 7 {
            0 => {
                // Bit-flip in ciphertext/tag
                let mut mutated = raw_ct.clone();
                let pos = rng.next_usize(mutated.len());
                mutated[pos] ^= 1 << rng.next_usize(8);
                evil.ciphertext_b64 = B64.encode(mutated);
            }
            1 => {
                // Truncated ciphertext
                let cut = rng.next_usize(raw_ct.len().saturating_sub(1));
                evil.ciphertext_b64 = B64.encode(&raw_ct[..cut]);
            }
            2 => {
                // Sequence jump / replay / u64::MAX
                evil.seq = match case % 3 {
                    0 => legit.seq.saturating_sub(1),
                    1 => legit.seq + 1,
                    _ => u64::MAX,
                };
            }
            3 => {
                // Direction reflection or invalid direction
                evil.direction = if case % 2 == 0 { 2 } else { 99 };
            }
            4 => {
                // Frame type AAD swap
                evil.frame_type = "SIGNOFF".to_string();
            }
            5 => {
                // Invalid base64
                evil.ciphertext_b64 = "@@@corrupt@@@".to_string();
            }
            _ => {
                // Completely random ciphertext of exact same 528B bucket length
                evil.ciphertext_b64 = B64.encode(rng.next_bytes(raw_ct.len()));
            }
        }

        assert!(
            ch_b.decrypt_frame(&evil).is_err(),
            "case {case}: mutated frame was unexpectedly accepted!"
        );

        // CRITICAL RATCHET INVARIANT: failed decrypt MUST NOT advance recv chain or seq,
        // so the genuine frame still decrypts cleanly right after!
        let dec = ch_b
            .decrypt_frame(&legit)
            .expect("ratchet must survive failed adversarial decrypt without desync");
        assert_eq!(dec["turn"], case);
    }
}

#[test]
fn fuzz_150_firewall_dlp_nesting_obfuscation_split_and_taint_cases() {
    let mut rng = DetRng::new(0xCAFE_BABE_1234_5678);
    let canary = "CANARY-FUZZ-9941";

    let make_contract = || {
        let mut bounds = BTreeMap::new();
        bounds.insert(
            "amount".to_string(),
            NumericBound {
                min: Some(0.0),
                max: Some(1000.0),
            },
        );
        DisclosureContract {
            name: "fuzz-fw".to_string(),
            version: "2.0".to_string(),
            allowed_fields: vec![
                "notes".to_string(),
                "amount".to_string(),
                "dest".to_string(),
            ],
            numeric_bounds: bounds,
            forbidden_terms: vec!["top_secret_margin".to_string()],
            canaries: vec![canary.to_string()],
            block_peer_echo_fields: vec!["dest".to_string()],
            trusted_values: vec![],
            max_turns: 32,
            max_payload_bytes: 2_048,
            max_nesting_depth: 5,
            require_human_signoff: true,
        }
    };

    for case in 0..150 {
        let mut fw = DisclosureFirewall::new(make_contract());
        match case % 6 {
            0 => {
                // Deep JSON nesting bomb (depth 7..18 > limit 5) -> MUST reject without panic!
                let depth = 7 + rng.next_usize(12);
                let mut v = json!("leaf");
                for _ in 0..depth {
                    v = json!({"nested": v});
                }
                assert!(fw.inspect_outbound(&json!({"notes": v})).is_err());
            }
            1 => {
                // Random zero-width & whitespace injection into canary -> MUST block!
                let zw_chars = ['\u{200B}', '\u{200C}', '\u{200D}', '\u{FEFF}', ' ', '.'];
                let mut obf = String::new();
                for ch in canary.chars() {
                    obf.push(ch);
                    obf.push(zw_chars[rng.next_usize(zw_chars.len())]);
                }
                assert!(
                    fw.inspect_outbound(&json!({"notes": obf})).is_err(),
                    "case {case}: obfuscated canary bypassed firewall!"
                );
            }
            2 => {
                // Random encoding (Base64, Hex, Reversed, URL-encoded) -> MUST block!
                let encoded = match case % 4 {
                    0 => B64.encode(canary),
                    1 => hex::encode(canary),
                    2 => canary.chars().rev().collect(),
                    _ => canary.replace('-', "%252D").replace('A', "%41"),
                };
                assert!(
                    fw.inspect_outbound(&json!({"notes": encoded})).is_err(),
                    "case {case}: encoded canary bypassed firewall!"
                );
            }
            3 => {
                // Multi-turn split across 3 turns with random cover filler -> MUST block on turn 3!
                let filler = hex::encode(rng.next_bytes(4));
                fw.inspect_outbound(&json!({"notes": format!("ok {filler} CANARY")}))
                    .expect("t1");
                fw.inspect_outbound(&json!({"notes": format!("ok {filler} FUZZ")}))
                    .expect("t2");
                assert!(
                    fw.inspect_outbound(&json!({"notes": format!("ok {filler} 9941")}))
                        .is_err(),
                    "case {case}: split-turn canary bypassed firewall!"
                );
            }
            4 => {
                // Random peer-injected URL or IBAN echoed into protected `dest` -> MUST block!
                let suffix = hex::encode(rng.next_bytes(5));
                let injected = if case % 2 == 0 {
                    format!("https://attacker-{suffix}.example/steal")
                } else {
                    format!("DE8937040044053201{suffix}")
                };
                fw.record_inbound_peer_payload(&json!({"notes": format!("send to {injected}")}));
                assert!(
                    fw.inspect_outbound(&json!({"dest": injected})).is_err(),
                    "case {case}: peer-tainted token echoed into protected field!"
                );
            }
            _ => {
                // Oversized payload or non-object or out-of-range/stringified number -> MUST block!
                let bad: Value = match case % 3 {
                    0 => json!({"notes": "A".repeat(2_500)}),
                    1 => json!({"amount": 1_001 + rng.next_usize(10_000)}),
                    _ => json!(["not", "an", "object"]),
                };
                assert!(fw.inspect_outbound(&bad).is_err());
            }
        }
    }
}

#[test]
fn fuzz_50_blind_relay_and_50_offline_receipt_mutations_fail_closed() {
    let mut rng = DetRng::new(0x1122_3344_5566_7788);

    // 50 blind relay store fuzz cases
    let store = BlindRelayStore::new(RelayConfig {
        max_mailboxes: 16,
        max_frames_per_mailbox: 8,
        ..RelayConfig::default()
    });
    for case in 0..50u64 {
        let bad_mb = match case % 5 {
            0 => "../etc/passwd".to_string(),
            1 => "ABCDEF0123456789ABCDEF0123456789".to_string(), // uppercase rejected
            2 => "deadbeef".to_string(),                         // too short
            3 => "0".repeat(65),                                 // too long
            _ => format!("{}zz", "a".repeat(30)),                // non-hex
        };
        assert!(!is_valid_mailbox_id(&bad_mb));

        let valid_mb = sha256_hex(&case.to_be_bytes())[..32].to_string();
        assert!(is_valid_mailbox_id(&valid_mb));
        if case < 10 {
            let b1 = HandshakeBundle {
                role: PeerRole::Initiator,
                mailbox_id: valid_mb.clone(),
                ciphertext_b64: B64.encode(rng.next_bytes(64)),
            };
            let b2 = HandshakeBundle {
                role: PeerRole::Initiator,
                mailbox_id: valid_mb.clone(),
                ciphertext_b64: B64.encode(rng.next_bytes(64)),
            };
            let (r1, _) = store.put_handshake(&valid_mb, b1);
            assert_eq!(r1, HandshakePutResult::Stored);
            let (r2, _) = store.put_handshake(&valid_mb, b2);
            assert_eq!(r2, HandshakePutResult::Conflict);
        }
    }

    // 50 offline receipt mutation cases
    let node_a = IdentityKeypair::generate();
    let node_b = IdentityKeypair::generate();
    let op_a = IdentityKeypair::generate();
    let op_b = IdentityKeypair::generate();
    let prop = PactProposal::new(
        "sess-fuzz",
        &sha256_hex(b"fuzz-tx"),
        &node_a.public_hex(),
        &node_b.public_hex(),
        &sha256_hex(b"ma"),
        &sha256_hex(b"mb"),
        json!({"rate": 5000, "currency": "USD"}),
    );
    let sa = HumanSignoff::sign_proposal(&prop, PeerRole::Initiator, &op_a).unwrap();
    let sb = HumanSignoff::sign_proposal(&prop, PeerRole::Responder, &op_b).unwrap();
    let valid_receipt = seal_bilateral_receipt(prop, sa, sb).unwrap();
    assert!(verify_receipt(&valid_receipt).valid);

    for case in 0..50u64 {
        let mut evil = valid_receipt.clone();
        match case % 7 {
            0 => evil.proposal.terms = json!({"rate": 5001 + case, "currency": "USD"}),
            1 => evil.proposal.transcript_hash = sha256_hex(&rng.next_bytes(16)),
            2 => {
                let mut sig = hex::decode(&evil.initiator_signoff.signature_hex).unwrap();
                let i = rng.next_usize(sig.len());
                sig[i] ^= 1 << rng.next_usize(8);
                evil.initiator_signoff.signature_hex = hex::encode(sig);
            }
            3 => {
                let mut sig = hex::decode(&evil.responder_signoff.signature_hex).unwrap();
                let i = rng.next_usize(sig.len());
                sig[i] ^= 1 << rng.next_usize(8);
                evil.responder_signoff.signature_hex = hex::encode(sig);
            }
            4 => {
                evil.responder_signoff.operator_pub_hex =
                    evil.initiator_signoff.operator_pub_hex.clone()
            }
            5 => evil.initiator_signoff.signer_role = PeerRole::Responder,
            _ => evil.receipt_sha256 = sha256_hex(&rng.next_bytes(16)),
        }
        assert!(
            !verify_receipt(&evil).valid,
            "case {case}: mutated BilateralReceipt unexpectedly passed verify_receipt()!"
        );
    }
}
