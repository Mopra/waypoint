//! storage::ResumeData::decode never panics and round trips.
#![no_main]

use libfuzzer_sys::fuzz_target;
use waypoint_core::storage::ResumeData;

fuzz_target!(|data: &[u8]| {
    let Ok(r) = ResumeData::decode(data) else {
        return;
    };
    let again = ResumeData::decode(&r.encode()).expect("own resume data does not decode");
    assert_eq!(again, r, "decode(encode(r)) != r");
});
