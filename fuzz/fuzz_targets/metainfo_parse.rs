//! metainfo::parse and from_info_bytes never panic; a parsed torrent's info
//! hash is the hash of its info bytes, and those bytes parse on their own.
#![no_main]

use libfuzzer_sys::fuzz_target;
use waypoint_core::metainfo;

fuzz_target!(|data: &[u8]| {
    let _ = metainfo::from_info_bytes(data);
    let Ok(m) = metainfo::parse(data) else {
        return;
    };
    assert_eq!(m.info_hash, metainfo::info_hash_of(&m.info_bytes));
    let _ = m.info.piece_count();
    let _ = m.info.piece_size(0);
    let _ = m.info.piece_size(m.info.piece_count().saturating_sub(1));
    let _ = m.info.piece_size(m.info.piece_count());
    let again = metainfo::from_info_bytes(&m.info_bytes)
        .expect("info bytes of a parsed torrent do not parse");
    assert_eq!(again.info_hash, m.info_hash);
});
