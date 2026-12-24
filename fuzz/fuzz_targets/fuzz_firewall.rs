#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use pactwire::firewall::DisclosureFirewall;
use pactwire::packs::builtin_pack;
use serde_json::{json, Value};

fuzz_target!(|data: &[u8]| {
    let mut contract = builtin_pack("freelance_sow").expect("pack");
    contract.canaries.push("FUZZ-CANARY-9911".to_string());
    let mut fw = DisclosureFirewall::new(contract);

    if let Ok(val) = serde_json::from_slice::<Value>(data) {
        fw.record_inbound_peer_payload(&val);
        let _ = fw.inspect_outbound(&val);
    } else if let Ok(text) = std::str::from_utf8(data) {
        fw.record_inbound_peer_payload(&json!({"notes": text}));
        let _ = fw.inspect_outbound(&json!({"notes": text}));
    }
});
