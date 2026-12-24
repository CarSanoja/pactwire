#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use pactwire::pact::{verify_receipt, BilateralReceipt};

fuzz_target!(|data: &[u8]| {
    if let Ok(receipt) = serde_json::from_slice::<BilateralReceipt>(data) {
        // Offline receipt verifier (Ed25519 + WebAuthn ES256) must NEVER panic on arbitrary input!
        let _ = verify_receipt(&receipt);
    }
});
