//! peer::Handshake::decode never panics; decode(encode(h)) == h.
#![no_main]

use libfuzzer_sys::fuzz_target;
use waypoint_core::peer::Handshake;

fuzz_target!(|data: &[u8]| {
    let Ok(h) = Handshake::decode(data) else {
        return;
    };
    let _ = h.supports_extensions();
    let _ = h.supports_dht();
    let bytes = h.encode();
    assert_eq!(
        Handshake::decode(&bytes).ok(),
        Some(h),
        "decode(encode(h)) != h"
    );
});
