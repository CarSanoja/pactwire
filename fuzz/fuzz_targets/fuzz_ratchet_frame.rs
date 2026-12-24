#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use pactwire::crypto::{
    generate_invite_code, sha256_hex, HandshakePeer, IdentityKeypair, PeerRole, WireEnvelope,
};
use serde_json::json;

fuzz_target!(|data: &[u8]| {
    let Ok(env) = serde_json::from_slice::<WireEnvelope>(data) else {
        return;
    };
    let code = generate_invite_code();
    let id_a = IdentityKeypair::generate();
    let id_b = IdentityKeypair::generate();
    let ma = sha256_hex(b"fuzz-a");
    let mb = sha256_hex(b"fuzz-b");
    let mut ha = HandshakePeer::new(PeerRole::Initiator, &code, &id_a, &ma).expect("a");
    let mut hb = HandshakePeer::new(PeerRole::Responder, &code, &id_b, &mb).expect("b");
    let ab = ha.create_bundle().expect("ab");
    let bb = hb.create_bundle().expect("bb");
    let mut ca = ha.complete(&bb).expect("ca");
    let mut cb = hb.complete(&ab).expect("cb");

    // Arbitrary fuzzed WireEnvelope must NEVER panic and MUST NOT desync genuine decryption!
    let _ = cb.decrypt_frame(&env);
    let legit = ca.encrypt_frame("MSG", &json!({"ok": true})).expect("enc");
    let dec = cb.decrypt_frame(&legit).expect("genuine frame must survive fuzzed probe");
    assert_eq!(dec["ok"], true);
});
