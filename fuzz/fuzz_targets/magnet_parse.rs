//! magnet::parse and percent_decode never panic; parse(to_uri(m)) == m.
#![no_main]

use libfuzzer_sys::fuzz_target;
use waypoint_core::magnet;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let _ = magnet::percent_decode(s);
    let Ok(m) = magnet::parse(s) else {
        return;
    };
    let uri = m.to_uri();
    let again = magnet::parse(&uri).expect("our own magnet URI does not parse");
    assert_eq!(again, m, "parse(to_uri(m)) != m");
});
