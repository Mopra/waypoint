//! peer::mse::Receiver fed arbitrary peer bytes in arbitrary splits never
//! panics, and never reads past MAX_HANDSHAKE_BYTES without an answer.
//!
//! Input layout: byte 0 picks the policy, bytes 1 to 4 are chunk sizes cycled
//! over the rest. The DH randomness is fixed so runs are reproducible.
#![no_main]

use libfuzzer_sys::fuzz_target;
use waypoint_core::id::InfoHash;
use waypoint_core::peer::mse::{self, EncryptionPolicy, Receiver};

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
    let _ = mse::is_plaintext_handshake(stream);

    let known = vec![InfoHash([0x11; 20]), InfoHash([0x22; 20])];
    let mut r = Receiver::new(known, policy, &[0x5a; 128]);
    let mut pos = 0;
    let mut i = 0;
    while pos < stream.len() {
        let size = ctl
            .get(i % ctl.len().max(1))
            .map_or(1, |&b| usize::from(b) * 64 + 1);
        let end = pos.saturating_add(size).min(stream.len());
        let res = r.feed(&stream[pos..end]);
        pos = end;
        i += 1;
        match res {
            Ok(p) if p.done.is_some() => return,
            Ok(_) => assert!(
                pos <= mse::MAX_HANDSHAKE_BYTES,
                "receiver still waiting after {pos} bytes"
            ),
            Err(_) => {
                // Errors are final: a later feed must error too.
                assert!(r.feed(b"x").is_err(), "feed after an error succeeded");
                return;
            }
        }
    }
});
