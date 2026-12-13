//! Peer wire codec and extension messages working together, as a connection
//! would use them: handshake, framed messages split at random, and a full
//! ut_metadata exchange checked against the info hash.

use waypoint_core::id::{InfoHash, PeerId};
use waypoint_core::limits;
use waypoint_core::peer::ext::{
    EXT_HANDSHAKE_ID, ExtError, ExtHandshake, MetadataAssembler, MetadataMsg, OUR_UT_METADATA,
    OUR_UT_PEX, Pex, UT_METADATA, metadata_piece,
};
use waypoint_core::peer::{
    BlockRef, Decoder, HANDSHAKE_LEN, Handshake, Message, PeerError, encode, max_message_len,
};
use waypoint_core::testkit::{Rng, TorrentBuilder};

/// Pushes `stream` into a fresh decoder in random sized chunks and collects
/// every message.
fn decode_split(stream: &[u8], max: usize, rng: &mut Rng) -> Vec<Message> {
    let mut d = Decoder::new(max);
    let mut out = Vec::new();
    let mut i = 0;
    while i < stream.len() {
        let n = 1 + rng.below(5000) as usize;
        let end = (i + n).min(stream.len());
        d.push(&stream[i..end]);
        while let Some(m) = d.next().unwrap() {
            out.push(m);
        }
        i = end;
    }
    assert_eq!(d.buffered(), 0);
    out
}

#[test]
fn handshake_then_messages_from_one_stream() {
    let ih = InfoHash([0x42; 20]);
    let hs = Handshake::new(ih, PeerId::ours([1; 12]), true, true);
    let mut stream = hs.encode().to_vec();
    let msgs = vec![
        Message::Bitfield(vec![0b1010_0000]),
        Message::Interested,
        Message::Unchoke,
        Message::Request(BlockRef {
            index: 2,
            begin: 0,
            length: 16384,
        }),
        Message::Piece {
            index: 2,
            begin: 0,
            data: vec![7; 16384],
        },
        Message::Extended {
            id: EXT_HANDSHAKE_ID,
            payload: ExtHandshake::ours(Some(1234), 6881, false).encode(),
        },
        Message::KeepAlive,
    ];
    for m in &msgs {
        encode(m, &mut stream);
    }
    let got = Handshake::decode(&stream).unwrap();
    assert_eq!(got.info_hash, ih);
    assert!(got.supports_extensions() && got.supports_dht());
    let mut rng = Rng::new(1);
    for _ in 0..50 {
        let back = decode_split(&stream[HANDSHAKE_LEN..], max_message_len(3), &mut rng);
        assert_eq!(back, msgs);
    }
}

#[test]
fn wrong_info_hash_is_visible_to_the_caller() {
    let ours = InfoHash([1; 20]);
    let theirs = Handshake::new(InfoHash([2; 20]), PeerId([9; 20]), false, false).encode();
    let hs = Handshake::decode(&theirs).unwrap();
    assert_ne!(hs.info_hash, ours);
}

#[test]
fn oversized_piece_frame_is_refused() {
    let max = max_message_len(10);
    let mut bytes = Vec::new();
    encode(
        &Message::Bitfield(vec![0; limits::EXTENSION_MESSAGE_MAX + 10]),
        &mut bytes,
    );
    let mut d = Decoder::new(max);
    d.push(&bytes[..8]);
    assert!(matches!(d.next(), Err(PeerError::MessageTooLong { .. })));
}

/// A torrent whose info dictionary spans several 16 KiB metadata pieces.
fn big_info_torrent() -> waypoint_core::testkit::BuiltTorrent {
    let mut b = TorrentBuilder::new("meta").piece_length(16384);
    for i in 0..300 {
        let name = format!("{i:04}_{}.bin", "n".repeat(100));
        b = b.file(&["dir", &name], vec![u8::try_from(i % 251).unwrap(); 10]);
    }
    b.build()
}

#[test]
fn metadata_exchange_over_the_wire() {
    let t = big_info_torrent();
    let size = t.info_bytes.len() as u64;
    assert!(size > 2 * 16384, "info dict should span several pieces");

    // Seeder advertises metadata_size; leecher reads it from the handshake.
    let seeder_hs = ExtHandshake::ours(Some(size), 6881, false);
    let leecher_hs = ExtHandshake::ours(None, 6882, false);
    let seen_by_leecher = ExtHandshake::decode(&seeder_hs.encode()).unwrap();
    let seen_by_seeder = ExtHandshake::decode(&leecher_hs.encode()).unwrap();
    let seeder_meta_id = seen_by_leecher.id_for(UT_METADATA).unwrap();
    let leecher_meta_id = seen_by_seeder.id_for(UT_METADATA).unwrap();
    assert_eq!(
        (seeder_meta_id, leecher_meta_id),
        (OUR_UT_METADATA, OUR_UT_METADATA)
    );

    let mut asm = MetadataAssembler::new(seen_by_leecher.metadata_size.unwrap()).unwrap();
    let mut rng = Rng::new(2);
    while let Some(piece) = asm.next_wanted() {
        // Leecher to seeder: request, framed.
        let mut wire = Vec::new();
        encode(
            &Message::Extended {
                id: seeder_meta_id,
                payload: MetadataMsg::Request { piece }.encode(),
            },
            &mut wire,
        );
        let Message::Extended { payload, .. } = decode_split(&wire, max_message_len(0), &mut rng)
            .pop()
            .unwrap()
        else {
            panic!("expected an extended message");
        };
        let MetadataMsg::Request { piece: asked } = MetadataMsg::decode(&payload).unwrap() else {
            panic!("expected a request");
        };
        // Seeder to leecher: data.
        let reply = MetadataMsg::Data {
            piece: asked,
            total_size: size,
            data: metadata_piece(&t.info_bytes, asked).unwrap().to_vec(),
        };
        let mut wire = Vec::new();
        encode(
            &Message::Extended {
                id: leecher_meta_id,
                payload: reply.encode(),
            },
            &mut wire,
        );
        let Message::Extended { payload, .. } = decode_split(&wire, max_message_len(0), &mut rng)
            .pop()
            .unwrap()
        else {
            panic!("expected an extended message");
        };
        let MetadataMsg::Data { piece, data, .. } = MetadataMsg::decode(&payload).unwrap() else {
            panic!("expected data");
        };
        asm.insert(piece, &data).unwrap();
    }
    assert!(asm.is_complete());
    assert_eq!(asm.finish(&t.info_hash).unwrap(), t.info_bytes);
}

#[test]
fn metadata_with_wrong_hash_is_discarded() {
    let t = big_info_torrent();
    let mut asm = MetadataAssembler::new(t.info_bytes.len() as u64).unwrap();
    let mut tampered = t.info_bytes.clone();
    tampered[100] ^= 1;
    for p in 0..asm.piece_count() {
        asm.insert(p, metadata_piece(&tampered, p).unwrap())
            .unwrap();
    }
    assert_eq!(asm.finish(&t.info_hash), Err(ExtError::HashMismatch));
}

#[test]
fn metadata_size_over_cap_is_refused() {
    let raw = format!(
        "d1:md11:ut_metadatai3ee13:metadata_sizei{}ee",
        limits::METADATA_MAX + 1
    );
    let hs = ExtHandshake::decode(raw.as_bytes()).unwrap();
    assert!(matches!(
        MetadataAssembler::new(hs.metadata_size.unwrap()),
        Err(ExtError::BadMetadataSize(_))
    ));
}

#[test]
fn private_torrent_sends_no_pex() {
    let hs = ExtHandshake::decode(&ExtHandshake::ours(None, 1, true).encode()).unwrap();
    assert_eq!(hs.id_for("ut_pex"), None);
    let hs = ExtHandshake::decode(&ExtHandshake::ours(None, 1, false).encode()).unwrap();
    assert_eq!(hs.id_for("ut_pex"), Some(OUR_UT_PEX));
}

#[test]
fn pex_through_the_codec() {
    let pex = Pex {
        added: vec![
            "192.0.2.1:6881".parse().unwrap(),
            "[2001:db8::1]:6881".parse().unwrap(),
        ],
        added_flags: vec![0x12, 0x01],
        dropped: vec!["198.51.100.7:51413".parse().unwrap()],
    };
    let mut wire = Vec::new();
    encode(
        &Message::Extended {
            id: OUR_UT_PEX,
            payload: pex.encode(),
        },
        &mut wire,
    );
    let mut d = Decoder::new(max_message_len(0));
    d.push(&wire);
    let Some(Message::Extended { id, payload }) = d.next().unwrap() else {
        panic!("expected an extended message");
    };
    assert_eq!(id, OUR_UT_PEX);
    assert_eq!(Pex::decode(&payload).unwrap(), pex);
}
