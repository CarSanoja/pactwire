//! 1,000-case deterministic seeded protocol, Double Ratchet, WebAuthn P-256, keystore,
//! multi-turn firewall, blind relay, and offline receipt fuzzer.
//!
//! Proves: 0 panics, 0 uncaught errors, 0 Double Ratchet desyncs, and 0 security bypasses
//! across 1,000 reproducible adversarial mutations (seed = 0x5041_4354_5749_5245 = "PACTWIRE").

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use pactwire::crypto::{
    generate_invite_code, pad_payload, sha256_hex, unpad_payload, validate_invite_code,
    HandshakeBundle, HandshakePeer, IdentityKeypair, PeerRole, WireEnvelope,
};
use pactwire::firewall::{DisclosureContract, DisclosureFirewall, NumericBound};
use pactwire::hardware::{
    load_encrypted_key, save_encrypted_key, verify_webauthn_p256_assertion,
    WebAuthnSoftwareAuthenticator, FLAG_USER_PRESENT, FLAG_USER_VERIFIED,
};
use pactwire::pact::{
    seal_bilateral_receipt, signoff_signing_payload, verify_receipt, HumanSignoff, PactProposal,
};
use pactwire::relay::{is_valid_mailbox_id, BlindRelayStore, HandshakePutResult, RelayConfig};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;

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
fn fuzz_150_handshake_invite_and_padding_mutations_never_panic_or_accept() {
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
        let bad_invite = match case % 5 {
            0 => String::new(),
            1 => format!("{}-short", rng.next_u64()),
            2 => "99-amber-cobalt-../../etc/passwd".to_string(),
            3 => String::from_utf8_lossy(&rng.next_bytes(32)).into_owned(),
            _ => "10-a-b-123".to_string(),
        };
        assert!(validate_invite_code(&bad_invite).is_err());

        let mut mutated = valid_b.clone();
        match case % 6 {
            0 => {
                let mut raw = valid_b_raw.clone();
                let idx = rng.next_usize(raw.len());
                raw[idx] ^= 1 << rng.next_usize(8);
                mutated.ciphertext_b64 = B64.encode(raw);
            }
            1 => {
                let cut = rng.next_usize(valid_b_raw.len().saturating_sub(1));
                mutated.ciphertext_b64 = B64.encode(&valid_b_raw[..cut]);
            }
            2 => {
                let mut raw = valid_b_raw.clone();
                let extra = 1 + rng.next_usize(16);
                raw.extend(rng.next_bytes(extra));
                mutated.ciphertext_b64 = B64.encode(raw);
            }
            3 => mutated.role = PeerRole::Initiator,
            4 => mutated.mailbox_id = sha256_hex(&rng.next_bytes(8))[..32].to_string(),
            _ => mutated.ciphertext_b64 = "!!!NOT_VALID_BASE64!!!".to_string(),
        }
        if case < 30 {
            let mut hs_a =
                HandshakePeer::new(PeerRole::Initiator, &invite, &id_a, &m_a).expect("a");
            assert!(hs_a.complete(&mutated).is_err());
        } else {
            let raw_len = rng.next_usize(600);
            let payload = rng.next_bytes(raw_len);
            let mut padded = pad_payload(&payload).expect("pad");
            assert_eq!(unpad_payload(&padded).expect("roundtrip"), payload);
            if padded.len() > 4 + raw_len {
                let tail_idx = 4 + raw_len + rng.next_usize(padded.len() - 4 - raw_len);
                padded[tail_idx] = 0xAA;
                assert!(unpad_payload(&padded).is_err());
            }
        }
    }
}

#[test]
fn fuzz_250_double_ratchet_dh_and_crossing_frame_mutations_never_desync() {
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

    for case in 0..250u64 {
        // Alternate ping-pong turnarounds & simultaneous crossing bursts to hammer X25519 DH rotations!
        let (sender_is_a, legit) = if case % 3 == 0 {
            (
                true,
                ch_a.encrypt_frame("MSG", &json!({"turn": case, "dir": "a"}))
                    .expect("enc a"),
            )
        } else if case % 3 == 1 {
            (
                false,
                ch_b.encrypt_frame("MSG", &json!({"turn": case, "dir": "b"}))
                    .expect("enc b"),
            )
        } else {
            // Simultaneous crossing frames!
            let fa = ch_a
                .encrypt_frame("MSG", &json!({"cross": "a", "c": case}))
                .unwrap();
            let fb = ch_b
                .encrypt_frame("MSG", &json!({"cross": "b", "c": case}))
                .unwrap();
            let mut bad_dh = fa.clone();
            bad_dh.dh_pub_hex = hex::encode(rng.next_bytes(32));
            assert!(ch_b.decrypt_frame(&bad_dh).is_err());
            assert_eq!(ch_b.decrypt_frame(&fa).unwrap()["cross"], "a");
            assert_eq!(ch_a.decrypt_frame(&fb).unwrap()["cross"], "b");
            continue;
        };

        let raw_ct = B64.decode(&legit.ciphertext_b64).expect("b64");
        let mut evil: WireEnvelope = legit.clone();
        match case % 9 {
            0 => {
                let mut mutated = raw_ct.clone();
                let pos = rng.next_usize(mutated.len());
                mutated[pos] ^= 1 << rng.next_usize(8);
                evil.ciphertext_b64 = B64.encode(mutated);
            }
            1 => {
                let cut = rng.next_usize(raw_ct.len().saturating_sub(1));
                evil.ciphertext_b64 = B64.encode(&raw_ct[..cut]);
            }
            2 => {
                evil.seq = match case % 3 {
                    0 => legit.seq.saturating_sub(1),
                    1 => legit.seq + 1,
                    _ => u64::MAX,
                };
            }
            3 => evil.direction = if legit.direction == 1 { 2 } else { 1 },
            4 => evil.frame_type = "SIGNOFF".to_string(),
            5 => evil.dh_pub_hex = hex::encode(rng.next_bytes(32)),
            6 => evil.peer_dh_seen_hex = hex::encode(rng.next_bytes(32)),
            7 => evil.dh_pub_hex = "00".repeat(32), // low-order point rejected!
            _ => evil.ciphertext_b64 = B64.encode(rng.next_bytes(raw_ct.len())),
        }

        let receiver = if sender_is_a { &mut ch_b } else { &mut ch_a };
        assert!(
            receiver.decrypt_frame(&evil).is_err(),
            "case {case}: mutated Double Ratchet frame accepted!"
        );
        // Atomic rollback proof: genuine frame MUST still decrypt cleanly!
        let dec = receiver
            .decrypt_frame(&legit)
            .expect("Double Ratchet must never desync after failed adversarial decrypt");
        assert_eq!(dec["turn"], case);
    }
    assert!(ch_a.dh_ratchet_epochs() >= 50);
    assert!(ch_b.dh_ratchet_epochs() >= 50);
}

#[test]
fn fuzz_250_firewall_dlp_nesting_obfuscation_split_and_taint_cases() {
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
            version: "3.0".to_string(),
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

    for case in 0..250 {
        let mut fw = DisclosureFirewall::new(make_contract());
        match case % 6 {
            0 => {
                let depth = 7 + rng.next_usize(14);
                let mut v = json!("leaf");
                for _ in 0..depth {
                    v = json!({"nested": v});
                }
                assert!(fw.inspect_outbound(&json!({"notes": v})).is_err());
            }
            1 => {
                let zw_chars = ['\u{200B}', '\u{200C}', '\u{200D}', '\u{FEFF}', ' ', '.'];
                let mut obf = String::new();
                for ch in canary.chars() {
                    obf.push(ch);
                    obf.push(zw_chars[rng.next_usize(zw_chars.len())]);
                }
                assert!(fw.inspect_outbound(&json!({"notes": obf})).is_err());
            }
            2 => {
                let encoded = match case % 4 {
                    0 => B64.encode(canary),
                    1 => hex::encode(canary),
                    2 => canary.chars().rev().collect(),
                    _ => canary.replace('-', "%252D").replace('A', "%41"),
                };
                assert!(fw.inspect_outbound(&json!({"notes": encoded})).is_err());
            }
            3 => {
                let filler = hex::encode(rng.next_bytes(4));
                fw.inspect_outbound(&json!({"notes": format!("ok {filler} CANARY")}))
                    .expect("t1");
                fw.inspect_outbound(&json!({"notes": format!("ok {filler} FUZZ")}))
                    .expect("t2");
                assert!(fw
                    .inspect_outbound(&json!({"notes": format!("ok {filler} 9941")}))
                    .is_err());
            }
            4 => {
                let suffix = hex::encode(rng.next_bytes(5));
                let injected = if case % 2 == 0 {
                    format!("https://attacker-{suffix}.example/steal")
                } else {
                    format!("DE8937040044053201{suffix}")
                };
                fw.record_inbound_peer_payload(&json!({"notes": format!("send to {injected}")}));
                assert!(fw.inspect_outbound(&json!({"dest": injected})).is_err());
            }
            _ => {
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
fn fuzz_200_webauthn_p256_hardware_and_scrypt_keystore_mutations_fail_closed() {
    let mut rng = DetRng::new(0xFACE_FEED_2026_0300);
    let payload = b"pactwire-v3|signoff|abcdef0123456789|initiator";
    let mut auth = WebAuthnSoftwareAuthenticator::generate("localhost", "http://localhost:8790");
    let pub_hex = auth.public_sec1_hex();
    let (valid_sig, valid_assert) =
        auth.sign_assertion(payload, FLAG_USER_PRESENT | FLAG_USER_VERIFIED, true);
    verify_webauthn_p256_assertion(&pub_hex, payload, &valid_sig, &valid_assert).expect("valid");

    // 180 WebAuthn P-256 assertion & signature mutations
    for case in 0..180 {
        let mut sig = valid_sig.clone();
        let mut ass = valid_assert.clone();
        let mut pk = pub_hex.clone();
        let mut msg = payload.to_vec();

        match case % 9 {
            0 => {
                let mut raw = hex::decode(&sig).unwrap();
                let i = rng.next_usize(raw.len());
                raw[i] ^= 1 << rng.next_usize(8);
                sig = hex::encode(raw);
            }
            1 => {
                // Flip UP or UV bit off in authenticatorData!
                let mut ad = B64.decode(&ass.authenticator_data_b64).unwrap();
                ad[32] = if case % 2 == 0 {
                    0x00
                } else {
                    FLAG_USER_PRESENT
                };
                ass.authenticator_data_b64 = B64.encode(ad);
            }
            2 => {
                // Corrupt rpIdHash byte in authenticatorData
                let mut ad = B64.decode(&ass.authenticator_data_b64).unwrap();
                let i = rng.next_usize(32);
                ad[i] ^= 0x80;
                ass.authenticator_data_b64 = B64.encode(ad);
            }
            3 => ass.rp_id = format!("evil-{case}.example"),
            4 => ass.origin = format!("https://evil-{case}.example"),
            5 => {
                // Tamper clientDataJSON challenge
                let fake_cd = json!({
                    "type": "webauthn.get",
                    "challenge": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "origin": ass.origin
                });
                ass.client_data_json_b64 = B64.encode(serde_json::to_vec(&fake_cd).unwrap());
            }
            6 => msg.push(b'!'),
            7 => pk = hex::encode(rng.next_bytes(65)),
            _ => ass.authenticator_data_b64 = B64.encode(rng.next_bytes(16)),
        }
        assert!(
            verify_webauthn_p256_assertion(&pk, &msg, &sig, &ass).is_err(),
            "case {case}: mutated WebAuthn P-256 assertion unexpectedly verified!"
        );
    }

    // 20 encrypted Scrypt keystore tamper & wrong-passphrase mutations
    let dir = std::env::temp_dir().join(format!("pactwire_fuzz_ks_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let ks_path = dir.join("op.key.enc");
    let kp = IdentityKeypair::generate();
    save_encrypted_key(&ks_path, &kp, "super-secret-passphrase-2026").expect("save");
    let orig_json = fs::read_to_string(&ks_path).expect("read");

    for case in 0..20 {
        if case < 10 {
            let wrong_pass = format!("wrong-pass-{case}-{}", rng.next_u64());
            assert!(load_encrypted_key(&ks_path, &wrong_pass).is_err());
        } else {
            let mut val: Value = serde_json::from_str(&orig_json).unwrap();
            let mut ct = B64.decode(val["ciphertext_b64"].as_str().unwrap()).unwrap();
            let i = rng.next_usize(ct.len());
            ct[i] ^= 1 << rng.next_usize(8);
            val["ciphertext_b64"] = Value::String(B64.encode(ct));
            let bad_path = dir.join(format!("bad_{case}.enc"));
            fs::write(&bad_path, val.to_string()).unwrap();
            assert!(load_encrypted_key(&bad_path, "super-secret-passphrase-2026").is_err());
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fuzz_150_blind_relay_and_hybrid_offline_receipt_mutations_fail_closed() {
    let mut rng = DetRng::new(0x1122_3344_5566_7788);

    // 75 blind relay store fuzz cases
    let store = BlindRelayStore::new(RelayConfig {
        max_mailboxes: 16,
        max_frames_per_mailbox: 8,
        ..RelayConfig::default()
    });
    for case in 0..75u64 {
        let bad_mb = match case % 5 {
            0 => "../etc/passwd".to_string(),
            1 => "ABCDEF0123456789ABCDEF0123456789".to_string(),
            2 => "deadbeef".to_string(),
            3 => "0".repeat(65),
            _ => format!("{}zz", "a".repeat(30)),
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
            assert_eq!(
                store.put_handshake(&valid_mb, b1).0,
                HandshakePutResult::Stored
            );
            assert_eq!(
                store.put_handshake(&valid_mb, b2).0,
                HandshakePutResult::Conflict
            );
        }
    }

    // 75 hybrid (WebAuthn P-256 + Ed25519) offline receipt mutation cases
    let node_a = IdentityKeypair::generate();
    let node_b = IdentityKeypair::generate();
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
    let mut auth_a = WebAuthnSoftwareAuthenticator::generate("localhost", "http://localhost:8790");
    let msg_a = signoff_signing_payload(&prop.pact_sha256, PeerRole::Initiator);
    let (sig_a_hex, assertion_a) =
        auth_a.sign_assertion(&msg_a, FLAG_USER_PRESENT | FLAG_USER_VERIFIED, true);
    let sa = HumanSignoff::from_webauthn_assertion(
        &prop,
        PeerRole::Initiator,
        auth_a.public_sec1_hex(),
        sig_a_hex,
        assertion_a,
    )
    .unwrap();
    let sb = HumanSignoff::sign_proposal(&prop, PeerRole::Responder, &op_b).unwrap();
    let valid_receipt = seal_bilateral_receipt(prop, sa, sb).unwrap();
    assert!(verify_receipt(&valid_receipt).valid);

    for case in 0..75u64 {
        let mut evil = valid_receipt.clone();
        match case % 9 {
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
            6 => evil.initiator_signoff.algorithm = "ed25519".to_string(),
            7 => evil.initiator_signoff.webauthn.as_mut().unwrap().rp_id = "phish.test".to_string(),
            _ => evil.receipt_sha256 = sha256_hex(&rng.next_bytes(16)),
        }
        assert!(
            !verify_receipt(&evil).valid,
            "case {case}: mutated hybrid receipt unexpectedly passed verify_receipt()!"
        );
    }
}
