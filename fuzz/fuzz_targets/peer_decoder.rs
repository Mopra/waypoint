//! peer::Decoder: arbitrary bytes pushed in arbitrary splits never panic, give
//! the same messages as one big push, and every message re-encodes to bytes
//! that decode back to it.
//!
//! Input layout: byte 0 picks the piece count (and so the frame cap), bytes 1
//! to 8 are chunk sizes cycled over the rest, which is the stream.
#![no_main]

use libfuzzer_sys::fuzz_target;
use waypoint_core::peer::{self, Decoder, Message, PeerError};

/// Drains the decoder, collecting messages and recoverable errors. Stops at
/// `Ok(None)` or the first unrecoverable error (which it records).
fn drain(d: &mut Decoder, out: &mut Vec<Result<Message, String>>) -> bool {
    loop {
        match d.next() {
            Ok(Some(m)) => out.push(Ok(m)),
            Ok(None) => return true,
            Err(e) => {
                let fatal = !e.is_recoverable();
                out.push(Err(e.to_string()));
                if fatal {
                    return false;
                }
            }
        }
    }
}

fn check_round_trip(msg: &Message, max: usize) {
    let mut bytes = Vec::new();
    peer::encode(msg, &mut bytes);
    let mut d = Decoder::new(max);
    d.push(&bytes);
    let got: Result<Option<Message>, PeerError> = d.next();
    match got {
        Ok(Some(m)) => assert_eq!(&m, msg, "decode(encode(m)) != m"),
        other => panic!("re-decoding {msg:?} gave {other:?}"),
    }
    assert_eq!(d.buffered(), 0, "re-encoded message left bytes behind");
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let piece_count = u32::from(sel) * 97;
    let max = peer::max_message_len(piece_count);
    let (ctl, stream) = rest.split_at(rest.len().min(8));

    // One push.
    let mut whole = Decoder::new(max);
    whole.push(stream);
    let mut expected = Vec::new();
    drain(&mut whole, &mut expected);

    // Split pushes.
    let mut split = Decoder::new(max);
    let mut got = Vec::new();
    let mut pos = 0;
    let mut i = 0;
    let mut alive = true;
    while pos < stream.len() && alive {
        let size = ctl
            .get(i % ctl.len().max(1))
            .map_or(1, |&b| usize::from(b) + 1);
        let end = pos.saturating_add(size).min(stream.len());
        split.push(&stream[pos..end]);
        pos = end;
        i += 1;
        alive = drain(&mut split, &mut got);
    }
    assert_eq!(got, expected, "split pushes decode differently");

    for m in expected.iter().flatten() {
        check_round_trip(m, max);
    }
});
