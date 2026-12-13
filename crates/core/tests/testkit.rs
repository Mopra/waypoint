//! Checks the test helpers themselves: built torrents are valid and fixtures load.

use bencode::Value;
use sha1::{Digest, Sha1};
use waypoint_core::id::InfoHash;
use waypoint_core::testkit::{BuiltTorrent, Rng, TorrentBuilder, fixture};

fn sha1(data: &[u8]) -> [u8; 20] {
    Sha1::digest(data).into()
}

fn get<'a>(v: &'a Value, key: &str) -> &'a Value {
    v.get(key.as_bytes())
        .unwrap_or_else(|| panic!("missing key {key}"))
}

fn text(v: &Value) -> String {
    String::from_utf8(v.as_bytes().expect("byte string").to_vec()).expect("utf8")
}

/// Common checks for any built torrent.
fn check_consistent(t: &BuiltTorrent) {
    let root = bencode::decode(&t.torrent_bytes).expect("torrent decodes");
    let info = get(&root, "info");
    assert_eq!(bencode::encode(info), t.info_bytes);
    assert_eq!(
        bencode::raw_dict_value(&t.torrent_bytes, b"info").expect("raw info"),
        Some(t.info_bytes.as_slice())
    );
    assert_eq!(t.info_hash, InfoHash(sha1(&t.info_bytes)));

    let plen = get(info, "piece length").as_int().expect("int");
    assert_eq!(plen, i64::from(t.piece_length));
    let pieces = get(info, "pieces").as_bytes().expect("bytes");
    assert_eq!(pieces.len(), t.pieces.len() * 20);
    let expected: Vec<[u8; 20]> = t.data.chunks(t.piece_length as usize).map(sha1).collect();
    assert_eq!(t.pieces, expected);
    assert_eq!(pieces, expected.concat().as_slice());

    let concat: Vec<u8> = t.files.iter().flat_map(|(_, d)| d.clone()).collect();
    assert_eq!(concat, t.data);
}

#[test]
fn single_file_torrent() {
    let data = Rng::new(1).bytes(40_000);
    let t = TorrentBuilder::single("a.bin", data.clone())
        .announce("http://tracker.example/announce")
        .build();
    check_consistent(&t);
    assert_eq!(t.piece_length, 16 * 1024);
    assert_eq!(t.pieces.len(), 3);
    assert_eq!(t.files, vec![(vec!["a.bin".to_string()], data.clone())]);

    let root = bencode::decode(&t.torrent_bytes).expect("decodes");
    assert_eq!(
        text(get(&root, "announce")),
        "http://tracker.example/announce"
    );
    assert!(root.get(b"announce-list").is_none());
    let info = get(&root, "info");
    assert_eq!(text(get(info, "name")), "a.bin");
    assert_eq!(get(info, "length").as_int(), Some(40_000));
    assert!(info.get(b"files").is_none());
    assert!(info.get(b"private").is_none());
}

#[test]
fn file_with_empty_path_is_single_file() {
    let a = TorrentBuilder::new("x").file(&[], b"hello").build();
    let b = TorrentBuilder::single("x", b"hello".to_vec()).build();
    assert_eq!(a.torrent_bytes, b.torrent_bytes);
    assert_eq!(a.info_hash, b.info_hash);
}

#[test]
fn multi_file_torrent() {
    let mut rng = Rng::new(2);
    let a = rng.bytes(10_000);
    let b = rng.bytes(25_000);
    let t = TorrentBuilder::new("root")
        .piece_length(8192)
        .file(&["a.bin"], a.clone())
        .file(&["dir", "b.bin"], b.clone())
        .announce("http://one.example/announce")
        .announce_tier(&["http://one.example/announce"])
        .announce_tier(&["udp://two.example:80", "http://three.example/a"])
        .private(true)
        .build();
    check_consistent(&t);
    assert_eq!(t.pieces.len(), 35_000usize.div_ceil(8192));
    assert_eq!(t.files[1].0, vec!["dir".to_string(), "b.bin".to_string()]);

    let root = bencode::decode(&t.torrent_bytes).expect("decodes");
    let tiers = get(&root, "announce-list").as_list().expect("list");
    assert_eq!(tiers.len(), 2);
    assert_eq!(tiers[1].as_list().map(<[Value]>::len), Some(2));
    let info = get(&root, "info");
    assert!(info.get(b"length").is_none());
    assert_eq!(get(info, "private").as_int(), Some(1));
    let files = get(info, "files").as_list().expect("files");
    assert_eq!(files.len(), 2);
    assert_eq!(get(&files[1], "length").as_int(), Some(25_000));
    let path: Vec<String> = get(&files[1], "path")
        .as_list()
        .expect("path")
        .iter()
        .map(text)
        .collect();
    assert_eq!(path, ["dir", "b.bin"]);
}

#[test]
fn private_flag_changes_the_info_hash() {
    let open = TorrentBuilder::single("p", b"data".to_vec()).build();
    let private = TorrentBuilder::single("p", b"data".to_vec())
        .private(true)
        .build();
    assert_ne!(open.info_hash, private.info_hash);
}

#[test]
fn build_is_deterministic() {
    let make = || {
        TorrentBuilder::new("d")
            .file(&["x"], Rng::new(9).bytes(5000))
            .build()
    };
    assert_eq!(make().torrent_bytes, make().torrent_bytes);
}

/// Fixtures and the info hash recorded for each in tests/fixtures/README.md.
const FIXTURES: &[(&str, &str)] = &[
    (
        "debian-13.8.0-amd64-netinst.iso.torrent",
        "e75a1a6b922815d64cfa9b8904208d3a85143495",
    ),
    (
        "ubuntu-26.04.1-live-server-amd64.iso.torrent",
        "e4f19cf636409b72571766c2ae89c98fc21a109d",
    ),
    (
        "alice_in_wonderland_librivox_archive.torrent",
        "c15fcd5b50b1a7f99b4cf4a049e03c7d5d5d1993",
    ),
];

#[test]
fn fixtures_load_and_match_recorded_hashes() {
    for (name, hex) in FIXTURES {
        let bytes = fixture(name);
        assert!(
            bytes.starts_with(b"d8:announce"),
            "{name} looks like a torrent"
        );
        let info = bencode::raw_dict_value(&bytes, b"info")
            .expect("parses")
            .unwrap_or_else(|| panic!("{name} has an info dict"));
        assert_eq!(InfoHash(sha1(info)).to_hex(), *hex, "{name}");
        bencode::decode(&bytes).unwrap_or_else(|e| panic!("{name} decodes: {e}"));
    }
}
