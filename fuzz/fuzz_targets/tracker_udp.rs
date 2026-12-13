//! tracker::udp response parsers (BEP 15) never panic. The transaction id is
//! taken from the input itself so the fuzzer gets past the tid check.
#![no_main]

use libfuzzer_sys::fuzz_target;
use waypoint_core::tracker::{self, udp};

fuzz_target!(|data: &[u8]| {
    let tid = data
        .get(4..8)
        .map_or(0, |b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
    let _ = udp::header(data);
    let _ = udp::parse_connect_response(data, tid);
    let _ = udp::parse_connect_response(data, 0x1234_5678);
    for ipv6 in [false, true] {
        if let Ok(r) = udp::parse_announce_response_family(data, tid, ipv6) {
            assert!(
                r.peers.len() <= tracker::PEERS_PER_RESPONSE_MAX,
                "too many peers: {}",
                r.peers.len()
            );
        }
    }
    let _ = udp::parse_announce_response(data, 0x1234_5678);
});
