//! utp::Packet::decode (BEP 29) never panics and round trips (unknown
//! extensions are dropped by decode, so the decoded packet is the reference).
#![no_main]

use libfuzzer_sys::fuzz_target;
use waypoint_core::utp::Packet;

fuzz_target!(|data: &[u8]| {
    let Ok(p) = Packet::decode(data) else {
        return;
    };
    let again = Packet::decode(&p.encode()).expect("own uTP packet does not decode");
    assert_eq!(again, p, "decode(encode(p)) != p");
});
