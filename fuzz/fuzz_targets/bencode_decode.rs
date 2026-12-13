//! bencode: decode never panics, and decode then encode then decode gives the
//! same value; the second encoding is canonical (encode is a fixed point).
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = bencode::raw_dict_value(data, b"info");
    let prefix = bencode::decode_prefix(data);
    let Ok(value) = bencode::decode(data) else {
        return;
    };
    // A whole input that decodes is also one prefix value using every byte.
    match prefix {
        Ok((v, used)) => {
            assert_eq!(v, value, "decode_prefix disagrees with decode");
            assert_eq!(used, data.len(), "decode_prefix did not use all bytes");
        }
        Err(e) => panic!("decode succeeded but decode_prefix failed: {e}"),
    }
    let encoded = bencode::encode(&value);
    let again = bencode::decode(&encoded).expect("re-decoding our own encoding failed");
    assert_eq!(again, value, "decode(encode(v)) != v");
    assert_eq!(bencode::encode(&again), encoded, "encode is not stable");
});
