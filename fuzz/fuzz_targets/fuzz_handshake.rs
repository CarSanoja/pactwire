#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use pactwire::crypto::{
    pad_payload, unpad_payload, validate_invite_code, HandshakeBundle,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = validate_invite_code(text);
        if let Ok(bundle) = serde_json::from_str::<HandshakeBundle>(text) {
            let _ = bundle.mailbox_id.len();
        }
    }
    let _ = unpad_payload(data);
    if data.len() <= 131_068 {
        if let Ok(padded) = pad_payload(data) {
            let roundtrip = unpad_payload(&padded).expect("valid pad must always unpad");
            assert_eq!(roundtrip, data);
        }
    }
});
