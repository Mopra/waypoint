//! peer::mse::Initiator: after `start`, arbitrary peer bytes in arbitrary
//! splits never panic, and it never waits past MAX_HANDSHAKE_BYTES.
//!
//! Input layout: byte 0 picks the policy, bytes 1 to 4 are chunk sizes cycled
//! over the rest. The DH randomness is fixed so runs are reproducible.
#![no_main]

use libfuzzer_sys::fuzz_target;
use waypoint_core::id::InfoHash;
use waypoint_core::peer::mse::{self, EncryptionPolicy, Initiator};

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let policy = if sel & 1 == 0 {
        EncryptionPolicy::Require
    } else {
        EncryptionPolicy::Prefer
    };
    let (ctl, stream) = rest.split_at(rest.len().min(4));

    let mut ini = Initiator::new(
        InfoHash([0x11; 20]),
        policy,
        &[0xa5; 128],
        b"\x13BitTorrent protocol".to_vec(),
    );
    assert!(ini.feed(b"").is_err(), "feed before start succeeded");
    let mut ini = Initiator::new(
        InfoHash([0x11; 20]),
        policy,
        &[0xa5; 128],
        b"\x13BitTorrent protocol".to_vec(),
    );
    let first = ini.start();
    assert!(!first.is_empty());
    let mut pos = 0;
    let mut i = 0;
    while pos < stream.len() {
        let size = ctl
            .get(i % ctl.len().max(1))
            .map_or(1, |&b| usize::from(b) * 16 + 1);
        let end = pos.saturating_add(size).min(stream.len());
        let res = ini.feed(&stream[pos..end]);
        pos = end;
        i += 1;
        match res {
            Ok(p) if p.done.is_some() => return,
            Ok(_) => assert!(
                pos <= mse::MAX_HANDSHAKE_BYTES,
                "initiator still waiting after {pos} bytes"
            ),
            Err(_) => {
                assert!(ini.feed(b"x").is_err(), "feed after an error succeeded");
                return;
            }
        }
    }
});
