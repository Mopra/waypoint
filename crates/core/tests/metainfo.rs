//! Parses the real .torrent fixtures and checks them against the facts in
//! `tests/fixtures/README.md` (info hashes computed independently).

use waypoint_core::metainfo::{self, Metainfo};
use waypoint_core::testkit::fixture;

fn load(name: &str) -> Metainfo {
    metainfo::parse(&fixture(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

#[test]
fn debian_netinst() {
    let m = load("debian-13.8.0-amd64-netinst.iso.torrent");
    assert_eq!(
        m.info_hash.to_hex(),
        "e75a1a6b922815d64cfa9b8904208d3a85143495"
    );
    assert_eq!(m.info.name, "debian-13.8.0-amd64-netinst.iso");
    assert!(!m.info.multi_file);
    assert_eq!(m.info.files.len(), 1);
    assert_eq!(m.info.files[0].path, vec![m.info.name.clone()]);
    assert_eq!(m.info.total_length, 794_820_608);
    assert_eq!(m.info.piece_length, 262_144);
    assert_eq!(m.info.piece_count(), 3032);
    assert!(!m.info.private);
    assert_eq!(
        m.announce_tiers,
        vec![vec![
            "http://bttracker.debian.org:6969/announce".to_string()
        ]]
    );
}

#[test]
fn ubuntu_live_server() {
    let m = load("ubuntu-26.04.1-live-server-amd64.iso.torrent");
    assert_eq!(
        m.info_hash.to_hex(),
        "e4f19cf636409b72571766c2ae89c98fc21a109d"
    );
    assert_eq!(m.info.name, "ubuntu-26.04.1-live-server-amd64.iso");
    assert_eq!(m.info.files.len(), 1);
    assert_eq!(m.info.total_length, 2_927_861_760);
    assert_eq!(m.info.piece_length, 262_144);
    assert_eq!(m.info.piece_count(), 11_169);
    assert!(!m.info.private);
    assert_eq!(m.announce_tiers.len(), 2);
    assert!(
        m.announce_tiers
            .iter()
            .flatten()
            .any(|t| t == "https://torrent.ubuntu.com/announce")
    );
}

#[test]
fn archive_org_multi_file() {
    let m = load("alice_in_wonderland_librivox_archive.torrent");
    assert_eq!(
        m.info_hash.to_hex(),
        "c15fcd5b50b1a7f99b4cf4a049e03c7d5d5d1993"
    );
    assert_eq!(m.info.name, "alice_in_wonderland_librivox");
    assert!(m.info.multi_file);
    assert_eq!(m.info.files.len(), 106);
    assert_eq!(m.info.total_length, 458_775_311);
    assert_eq!(m.info.piece_length, 524_288);
    assert_eq!(m.info.piece_count(), 876);
    assert_eq!(
        m.info.files[0].path,
        vec!["AliceInWonderland_librivox.m4b".to_string()]
    );
    assert_eq!(m.info.files[0].length, 87_525_736);
    assert_eq!(m.announce_tiers.len(), 2);
    assert!(!m.info.private);
}

#[test]
fn metadata_round_trip_for_every_fixture() {
    for name in [
        "debian-13.8.0-amd64-netinst.iso.torrent",
        "ubuntu-26.04.1-live-server-amd64.iso.torrent",
        "alice_in_wonderland_librivox_archive.torrent",
    ] {
        let full = load(name);
        assert_eq!(metainfo::info_hash_of(&full.info_bytes), full.info_hash);
        let bare = metainfo::from_info_bytes(&full.info_bytes).unwrap();
        assert_eq!(bare.info, full.info, "{name}");
        assert_eq!(bare.info_hash, full.info_hash, "{name}");
        let last = full.info.piece_count() - 1;
        let last_size = full.info.piece_size(last).unwrap();
        assert!(last_size > 0 && last_size <= full.info.piece_length);
        assert_eq!(
            u64::from(last) * u64::from(full.info.piece_length) + u64::from(last_size),
            full.info.total_length
        );
    }
}
