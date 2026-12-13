//! tracker::parse_announce_response (HTTP tracker body) and the compact peer
//! parsers never panic.
#![no_main]

use libfuzzer_sys::fuzz_target;
use waypoint_core::tracker;

fuzz_target!(|data: &[u8]| {
    let _ = tracker::parse_compact_v4(data);
    let _ = tracker::parse_compact_v6(data);
    if let Ok(r) = tracker::parse_announce_response(data) {
        assert!(
            r.peers.len() <= tracker::PEERS_PER_RESPONSE_MAX,
            "too many peers: {}",
            r.peers.len()
        );
    }
});
