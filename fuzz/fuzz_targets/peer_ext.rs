//! peer::ext decoders (BEP 10 handshake, BEP 9 metadata, BEP 11 PEX) never
//! panic on the same input, and each round trips through its encoder.
#![no_main]

use libfuzzer_sys::fuzz_target;
use waypoint_core::peer::ext::{ExtHandshake, MetadataMsg, Pex};

fuzz_target!(|data: &[u8]| {
    if let Ok(h) = ExtHandshake::decode(data) {
        let _ = h.id_for("ut_metadata");
        let _ = h.id_for("ut_pex");
        let again = ExtHandshake::decode(&h.encode()).expect("own ext handshake does not decode");
        assert_eq!(again, h, "ExtHandshake decode(encode(h)) != h");
    }
    if let Ok(m) = MetadataMsg::decode(data) {
        let again = MetadataMsg::decode(&m.encode()).expect("own metadata message does not decode");
        assert_eq!(again, m, "MetadataMsg decode(encode(m)) != m");
    }
    if let Ok(p) = Pex::decode(data) {
        let _ = p.is_empty();
        let again = Pex::decode(&p.encode()).expect("own PEX message does not decode");
        assert_eq!(again, p, "Pex decode(encode(p)) != p");
    }
});
