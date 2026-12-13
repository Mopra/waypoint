//! Integration tests for the bencode crate: BEP 3 examples, strictness, offsets,
//! randomised round trips and hostile input.

use bencode::{
    COST_PER_INPUT_BYTE, Error, MAX_DECODE_COST, MAX_DEPTH, MIN_DECODE_BUDGET, Value, decode,
    decode_prefix, encode, encode_into, raw_dict_value,
};
use std::collections::BTreeMap;

/// Tiny deterministic xorshift64* generator (the crate has no dependencies, so no testkit).
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed.max(1))
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u64() as u8).collect()
    }
}

fn b(s: &str) -> Value {
    Value::from(s)
}

// BEP 3 examples

#[test]
fn bep3_strings() {
    assert_eq!(decode(b"4:spam").unwrap(), b("spam"));
    assert_eq!(decode(b"0:").unwrap(), b(""));
    assert_eq!(encode(&b("spam")), b"4:spam");
}

#[test]
fn bep3_integers() {
    assert_eq!(decode(b"i3e").unwrap(), Value::Int(3));
    assert_eq!(decode(b"i-3e").unwrap(), Value::Int(-3));
    assert_eq!(decode(b"i0e").unwrap(), Value::Int(0));
    assert_eq!(encode(&Value::Int(3)), b"i3e");
    assert_eq!(encode(&Value::Int(-3)), b"i-3e");
    assert_eq!(encode(&Value::Int(0)), b"i0e");
    // BEP 3: i-0e is invalid, as are leading zeros like i03e.
    assert_eq!(decode(b"i-0e"), Err(Error::InvalidInt(1)));
    assert_eq!(decode(b"i03e"), Err(Error::InvalidInt(1)));
}

#[test]
fn bep3_lists() {
    let v = Value::List(vec![b("spam"), b("eggs")]);
    assert_eq!(decode(b"l4:spam4:eggse").unwrap(), v);
    assert_eq!(encode(&v), b"l4:spam4:eggse");
    assert_eq!(decode(b"le").unwrap(), Value::List(vec![]));
}

#[test]
fn bep3_dicts() {
    let v = Value::dict([("cow", b("moo")), ("spam", b("eggs"))]);
    assert_eq!(decode(b"d3:cow3:moo4:spam4:eggse").unwrap(), v);
    assert_eq!(encode(&v), b"d3:cow3:moo4:spam4:eggse");

    let v = Value::dict([("spam", Value::List(vec![b("a"), b("b")]))]);
    assert_eq!(decode(b"d4:spaml1:a1:bee").unwrap(), v);
    assert_eq!(encode(&v), b"d4:spaml1:a1:bee");

    assert_eq!(decode(b"de").unwrap(), Value::Dict(BTreeMap::new()));
}

// Integer edge cases

#[test]
fn int_limits() {
    assert_eq!(
        decode(b"i9223372036854775807e").unwrap(),
        Value::Int(i64::MAX)
    );
    assert_eq!(
        decode(b"i-9223372036854775808e").unwrap(),
        Value::Int(i64::MIN)
    );
    assert_eq!(decode(b"i9223372036854775808e"), Err(Error::InvalidInt(1)));
    assert_eq!(decode(b"i-9223372036854775809e"), Err(Error::InvalidInt(1)));
    assert_eq!(
        decode(b"i99999999999999999999999e"),
        Err(Error::InvalidInt(1))
    );
    for n in [i64::MIN, -1, 0, 1, i64::MAX] {
        assert_eq!(decode(&encode(&Value::Int(n))).unwrap(), Value::Int(n));
    }
}

#[test]
fn int_malformed() {
    assert_eq!(decode(b"ie"), Err(Error::InvalidInt(1)));
    assert_eq!(decode(b"i-e"), Err(Error::InvalidInt(1)));
    assert_eq!(decode(b"i-03e"), Err(Error::InvalidInt(1)));
    assert_eq!(decode(b"i00e"), Err(Error::InvalidInt(1)));
    assert_eq!(decode(b"i+1e"), Err(Error::InvalidInt(1)));
    assert_eq!(decode(b"i1x2e"), Err(Error::InvalidInt(2)));
    assert_eq!(decode(b"i--1e"), Err(Error::InvalidInt(2)));
    assert_eq!(decode(b"i 1e"), Err(Error::InvalidInt(1)));
}

// Every error variant with its offset

#[test]
fn error_unexpected_end() {
    assert_eq!(decode(b""), Err(Error::UnexpectedEnd(0)));
    assert_eq!(decode(b"i42"), Err(Error::UnexpectedEnd(3)));
    assert_eq!(decode(b"i"), Err(Error::UnexpectedEnd(1)));
    assert_eq!(decode(b"l4:spam"), Err(Error::UnexpectedEnd(7)));
    assert_eq!(decode(b"d3:cow"), Err(Error::UnexpectedEnd(6)));
    assert_eq!(decode(b"4"), Err(Error::UnexpectedEnd(1)));
    // Length larger than what remains: rejected before any allocation.
    assert_eq!(decode(b"5:spam"), Err(Error::UnexpectedEnd(6)));
    assert_eq!(
        decode(b"18446744073709551615:x"),
        Err(Error::UnexpectedEnd(22))
    );
}

#[test]
fn error_invalid_byte() {
    assert_eq!(decode(b"x"), Err(Error::InvalidByte(0)));
    assert_eq!(decode(b"l4:spamxe"), Err(Error::InvalidByte(7)));
    // Dictionary keys must be byte strings.
    assert_eq!(decode(b"di1e3:fooe"), Err(Error::InvalidByte(1)));
    assert_eq!(decode(b"d3:cow3:mooli1eee"), Err(Error::InvalidByte(11)));
    assert_eq!(decode(b"e"), Err(Error::InvalidByte(0)));
}

#[test]
fn error_invalid_int_in_string_length() {
    assert_eq!(decode(b"04:spam"), Err(Error::InvalidInt(0)));
    assert_eq!(decode(b"l00:e"), Err(Error::InvalidInt(1)));
    assert_eq!(decode(b"4x:spam"), Err(Error::InvalidInt(1)));
    assert_eq!(
        decode(b"99999999999999999999999:x"),
        Err(Error::InvalidInt(0))
    );
}

#[test]
fn error_trailing_data() {
    assert_eq!(decode(b"i1ei2e"), Err(Error::TrailingData(3)));
    assert_eq!(decode(b"4:spamX"), Err(Error::TrailingData(6)));
    assert_eq!(decode(b"dee"), Err(Error::TrailingData(2)));
}

#[test]
fn error_duplicate_key() {
    assert_eq!(decode(b"d1:ai1e1:ai2ee"), Err(Error::DuplicateKey(7)));
    assert_eq!(
        decode(b"d1:ai1e1:bi1e1:ai2ee"),
        Err(Error::DuplicateKey(13))
    );
}

#[test]
fn error_depth_exceeded() {
    let mut ok = vec![b'l'; MAX_DEPTH];
    ok.extend(vec![b'e'; MAX_DEPTH]);
    assert!(decode(&ok).is_ok());

    let mut too_deep = vec![b'l'; MAX_DEPTH + 1];
    too_deep.extend(vec![b'e'; MAX_DEPTH + 1]);
    assert_eq!(decode(&too_deep), Err(Error::DepthExceeded(MAX_DEPTH)));

    let mut dicts = Vec::new();
    for _ in 0..=MAX_DEPTH {
        dicts.extend_from_slice(b"d1:k");
    }
    assert_eq!(decode(&dicts), Err(Error::DepthExceeded(MAX_DEPTH * 4)));
}

#[test]
fn deep_nesting_does_not_overflow_stack() {
    let hostile = vec![b'l'; 100_000];
    assert_eq!(decode(&hostile), Err(Error::DepthExceeded(MAX_DEPTH)));
    let hostile = vec![b'd'; 100_000];
    // 'd' as a key is an invalid byte, found before depth matters.
    assert_eq!(decode(&hostile), Err(Error::InvalidByte(1)));
    assert_eq!(
        raw_dict_value(&vec![b'l'; 100_000], b"info"),
        Err(Error::DepthExceeded(MAX_DEPTH))
    );
}

#[test]
fn error_display_and_offset() {
    let errors = [
        Error::UnexpectedEnd(1),
        Error::InvalidByte(2),
        Error::InvalidInt(3),
        Error::TrailingData(4),
        Error::DepthExceeded(5),
        Error::DuplicateKey(6),
        Error::TooManyValues(7),
    ];
    for (i, e) in errors.iter().enumerate() {
        assert_eq!(e.offset(), i + 1);
        let text = e.to_string();
        assert!(text.contains(&(i + 1).to_string()), "{text}");
        let _: &dyn std::error::Error = e;
    }
}

// Decoding policy

#[test]
fn unsorted_keys_accepted_and_reencoded_sorted() {
    let v = decode(b"d4:spam4:eggs3:cow3:mooe").unwrap();
    assert_eq!(encode(&v), b"d3:cow3:moo4:spam4:eggse");
}

#[test]
fn binary_strings() {
    let raw: Vec<u8> = (0..=255).collect();
    let mut enc = b"256:".to_vec();
    enc.extend_from_slice(&raw);
    let v = decode(&enc).unwrap();
    assert_eq!(v.as_bytes(), Some(&raw[..]));
    assert_eq!(v.as_str(), None);
    assert_eq!(encode(&v), enc);
}

#[test]
fn decode_prefix_leaves_tail() {
    let input = b"d8:msg_typei1e5:piecei0eeBINARYTAIL";
    let (v, used) = decode_prefix(input).unwrap();
    assert_eq!(used, input.len() - 10);
    assert_eq!(&input[used..], b"BINARYTAIL");
    assert_eq!(v.get(b"msg_type").and_then(Value::as_int), Some(1));
    assert_eq!(decode_prefix(b"i1e").unwrap(), (Value::Int(1), 3));
    assert_eq!(decode_prefix(b"i1"), Err(Error::UnexpectedEnd(2)));
}

// Accessors and constructors

#[test]
fn accessors() {
    let v = Value::dict([
        ("n", Value::from(7)),
        ("s", Value::from("text")),
        ("l", Value::from(vec![Value::from(1), Value::from(2)])),
        ("b", Value::from(vec![0xffu8, 0])),
        ("o", Value::from(String::from("owned"))),
        ("r", Value::from(&b"raw"[..])),
    ]);
    assert_eq!(v.get(b"n").and_then(Value::as_int), Some(7));
    assert_eq!(v.get(b"s").and_then(Value::as_str), Some("text"));
    assert_eq!(v.get(b"o").and_then(Value::as_str), Some("owned"));
    assert_eq!(v.get(b"r").and_then(Value::as_bytes), Some(&b"raw"[..]));
    assert_eq!(
        v.get(b"l").and_then(Value::as_list).map(<[Value]>::len),
        Some(2)
    );
    assert_eq!(v.get(b"b").and_then(Value::as_str), None);
    assert_eq!(v.get(b"missing"), None);
    assert_eq!(v.as_dict().map(BTreeMap::len), Some(6));
    assert_eq!(Value::Int(1).get(b"n"), None);
    assert_eq!(Value::Int(1).as_bytes(), None);
    assert_eq!(Value::Int(1).as_list(), None);
    assert_eq!(Value::Int(1).as_dict(), None);
    assert_eq!(b("x").as_int(), None);
    let mut out = b"prefix".to_vec();
    encode_into(&Value::Int(5), &mut out);
    assert_eq!(out, b"prefixi5e");
}

// raw_dict_value

#[test]
fn raw_dict_value_returns_original_span() {
    // Unsorted keys inside info: a re-encoding would differ, the raw span must not.
    let torrent: &[u8] = b"d8:announce14:http://t/a/ann4:infod6:lengthi10e4:name5:a.txt12:piece lengthi16384e6:pieces20:AAAAAAAAAAAAAAAAAAAAe7:comment2:hie";
    let raw = raw_dict_value(torrent, b"info").unwrap().unwrap();
    assert_eq!(
        raw,
        &b"d6:lengthi10e4:name5:a.txt12:piece lengthi16384e6:pieces20:AAAAAAAAAAAAAAAAAAAAe"[..]
    );
    assert_eq!(
        raw_dict_value(torrent, b"announce").unwrap(),
        Some(&b"14:http://t/a/ann"[..])
    );
    assert_eq!(
        raw_dict_value(torrent, b"comment").unwrap(),
        Some(&b"2:hi"[..])
    );
    assert_eq!(raw_dict_value(torrent, b"nope").unwrap(), None);

    let unsorted: &[u8] = b"d4:infod4:name1:x6:lengthi1ee1:ai1ee";
    let raw = raw_dict_value(unsorted, b"info").unwrap().unwrap();
    assert_eq!(raw, &b"d4:name1:x6:lengthi1ee"[..]);
    assert_ne!(encode(&decode(raw).unwrap()), raw);
}

#[test]
fn raw_dict_value_errors() {
    assert_eq!(raw_dict_value(b"i1e", b"info").unwrap(), None);
    assert_eq!(raw_dict_value(b"l4:infoe", b"info").unwrap(), None);
    assert_eq!(raw_dict_value(b"", b"info"), Err(Error::UnexpectedEnd(0)));
    assert_eq!(raw_dict_value(b"i1", b"info"), Err(Error::UnexpectedEnd(2)));
    assert_eq!(
        raw_dict_value(b"d4:infoi1e", b"info"),
        Err(Error::UnexpectedEnd(10))
    );
    assert_eq!(
        raw_dict_value(b"d4:infoi1eex", b"info"),
        Err(Error::TrailingData(11))
    );
    assert_eq!(
        raw_dict_value(b"d4:infoi1e4:infoi2ee", b"info"),
        Err(Error::DuplicateKey(10))
    );
    assert_eq!(
        raw_dict_value(b"di1ei1ee", b"info"),
        Err(Error::InvalidByte(1))
    );
}

// Randomised

fn random_value(rng: &mut Rng, depth: usize) -> Value {
    let kind = if depth >= 6 {
        rng.below(2)
    } else {
        rng.below(4)
    };
    match kind {
        0 => {
            let n = match rng.below(4) {
                0 => rng.next_u64() as i64,
                1 => *[i64::MIN, i64::MAX, 0, -1, 1]
                    .get(rng.below(5) as usize)
                    .unwrap(),
                _ => rng.below(2000) as i64 - 1000,
            };
            Value::Int(n)
        }
        1 => {
            let len = rng.below(24) as usize;
            Value::Bytes(rng.bytes(len))
        }
        2 => {
            let len = rng.below(6) as usize;
            Value::List((0..len).map(|_| random_value(rng, depth + 1)).collect())
        }
        _ => {
            let len = rng.below(6) as usize;
            let mut map = BTreeMap::new();
            for _ in 0..len {
                let klen = rng.below(8) as usize;
                map.insert(rng.bytes(klen), random_value(rng, depth + 1));
            }
            Value::Dict(map)
        }
    }
}

#[test]
fn random_values_round_trip() {
    let mut rng = Rng::new(0x5EED_0001);
    for _ in 0..3000 {
        let v = random_value(&mut rng, 0);
        let enc = encode(&v);
        assert_eq!(decode(&enc).unwrap(), v);
        // Canonical: encoding the decoded value gives the same bytes.
        assert_eq!(encode(&decode(&enc).unwrap()), enc);
        let (pv, used) = decode_prefix(&enc).unwrap();
        assert_eq!((pv, used), (v, enc.len()));
    }
}

#[test]
fn random_bytes_never_panic() {
    let mut rng = Rng::new(0xBAD_F00D);
    let alphabet = b"ilde0123456789:-x";
    for i in 0..20000 {
        let len = rng.below(64) as usize;
        let input: Vec<u8> = if i % 2 == 0 {
            rng.bytes(len)
        } else {
            (0..len)
                .map(|_| alphabet[rng.below(alphabet.len() as u64) as usize])
                .collect()
        };
        match decode(&input) {
            Ok(v) => assert_eq!(decode(&encode(&v)).unwrap(), v),
            Err(e) => assert!(e.offset() <= input.len()),
        }
        let _ = decode_prefix(&input);
        let _ = raw_dict_value(&input, b"info");
    }
}

#[test]
fn mutated_valid_input_never_panics() {
    let mut rng = Rng::new(42);
    for _ in 0..3000 {
        let mut enc = encode(&random_value(&mut rng, 0));
        if enc.is_empty() {
            continue;
        }
        for _ in 0..=rng.below(3) {
            let at = rng.below(enc.len() as u64) as usize;
            enc[at] = rng.next_u64() as u8;
        }
        let cut = rng.below(enc.len() as u64 + 1) as usize;
        let input = &enc[..cut];
        if let Err(e) = decode(input) {
            assert!(e.offset() <= input.len());
        }
        let _ = raw_dict_value(input, b"info");
    }
}

// Fixtures (round trip byte for byte, once real .torrent files land in crates/core/tests/fixtures)

#[test]
fn fixtures_round_trip() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../core/tests/fixtures");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("torrent") {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        let v = decode(&bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert_eq!(encode(&v), bytes, "{} does not round trip", path.display());
        let info = raw_dict_value(&bytes, b"info").unwrap().unwrap();
        assert_eq!(encode(&decode(info).unwrap()), info);
    }
}

// Memory budget

/// Wraps `count` copies of `item` in one list.
fn list_of(item: &[u8], count: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(item.len() * count + 2);
    v.push(b'l');
    for _ in 0..count {
        v.extend_from_slice(item);
    }
    v.push(b'e');
    v
}

#[test]
fn empty_lists_32_mib_hit_value_budget() {
    let input = list_of(b"le", 16 * 1024 * 1024);
    let Err(Error::TooManyValues(at)) = decode(&input) else {
        panic!("expected TooManyValues");
    };
    // Every value costs at least 32 estimated bytes, so the number of values built
    // before stopping is bounded by the budget: at most MAX_DECODE_COST / 32 of them,
    // each 2 input bytes long.
    let values_built = (at - 1) / 2;
    assert!(values_built <= MAX_DECODE_COST / 32, "{values_built}");
    assert!(values_built >= MAX_DECODE_COST / 32 - 2, "{values_built}");
    assert_eq!(
        raw_dict_value(&input, b"info"),
        Err(Error::TooManyValues(at))
    );
}

#[test]
fn tiny_dicts_hit_budget_relative_to_input() {
    // Each d0:i0ee is 7 bytes but a whole B-tree node in memory.
    let input = list_of(b"d0:i0ee", 20_000);
    assert!(matches!(decode(&input), Err(Error::TooManyValues(_))));
    let budget = input.len() * COST_PER_INPUT_BYTE;
    let Err(Error::TooManyValues(at)) = decode(&input) else {
        unreachable!()
    };
    // Stopped long before the end: well under budget / 700 dicts were built.
    assert!((at - 1) / 7 <= budget / 700, "{at}");
}

#[test]
fn small_inputs_get_the_minimum_budget() {
    // One tiny dict costs far more than 64 times its 7 bytes; the floor lets it through.
    const { assert!(7 * COST_PER_INPUT_BYTE < 700) };
    assert!(decode(b"d0:i0ee").is_ok());
    // 50 of them (352 bytes, about 40 KiB estimated) fit the floor, 100 do not.
    assert!(decode(&list_of(b"d0:i0ee", 50)).is_ok());
    assert!(matches!(
        decode(&list_of(b"d0:i0ee", 100)),
        Err(Error::TooManyValues(_))
    ));
    const { assert!(MIN_DECODE_BUDGET < 100 * 700) };
}

#[test]
fn many_file_torrent_fits_budget() {
    // 20000 tiny files with three path components: a realistic worst case shape.
    let mut t = b"d8:announce8:http://x4:infod5:files".to_vec();
    t.extend(list_of(b"d6:lengthi1e4:pathl1:a1:b5:c.txtee", 20_000));
    t.extend_from_slice(b"4:name1:x12:piece lengthi16384e6:pieces20:AAAAAAAAAAAAAAAAAAAAee");
    let v = decode(&t).unwrap();
    let files = v
        .get(b"info")
        .and_then(|i| i.get(b"files"))
        .and_then(Value::as_list);
    assert_eq!(files.map(<[Value]>::len), Some(20_000));
    assert!(raw_dict_value(&t, b"info").unwrap().is_some());
    assert_eq!(encode(&v), t);
}
