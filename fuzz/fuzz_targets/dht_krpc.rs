//! dht KRPC decode (BEP 5) never panics and round trips; a failed query gets
//! an error reply that encodes. Saved state and compact node lists too.
#![no_main]

use libfuzzer_sys::fuzz_target;
use waypoint_core::dht;

fuzz_target!(|data: &[u8]| {
    let _ = dht::decode_nodes(data);
    let _ = dht::decode_nodes6(data);
    let _ = dht::decode_peer(data);
    if let Ok(state) = dht::decode_state(data) {
        let again =
            dht::decode_state(&dht::encode_state(&state)).expect("own state does not decode");
        assert_eq!(again, state, "decode_state(encode_state(s)) != s");
    }
    match dht::decode(data) {
        Ok(msg) => {
            let bytes = dht::encode(&msg);
            let again = dht::decode(&bytes).expect("own KRPC message does not decode");
            assert_eq!(again, msg, "decode(encode(m)) != m");
        }
        Err(e) => {
            if let Some(reply) = dht::query_error_reply(data, &e) {
                let bytes = dht::encode(&reply);
                assert!(
                    dht::decode(&bytes).is_ok(),
                    "own error reply does not decode"
                );
            }
        }
    }
});
