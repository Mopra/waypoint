# Test fixtures

Real .torrent files of freely licensed content, downloaded unchanged on 2026-12-13. Load them in tests with `waypoint_core::testkit::fixture("<file>")`.

The expected info hash is the SHA-1 of the raw bencoded `info` value as it appears in the file. It was computed independently with Python's `hashlib` over that byte span. The archive.org hash also matches the `btih` that archive.org publishes for the item in its metadata API.

| File | Kind | Source URL | Expected info hash |
| --- | --- | --- | --- |
| `debian-13.8.0-amd64-netinst.iso.torrent` | single file | https://cdimage.debian.org/debian-cd/current/amd64/bt-cd/debian-13.8.0-amd64-netinst.iso.torrent | `e75a1a6b922815d64cfa9b8904208d3a85143495` |
| `ubuntu-26.04.1-live-server-amd64.iso.torrent` | single file | https://releases.ubuntu.com/26.04.1/ubuntu-26.04.1-live-server-amd64.iso.torrent | `e4f19cf636409b72571766c2ae89c98fc21a109d` |
| `alice_in_wonderland_librivox_archive.torrent` | multi file | https://archive.org/download/alice_in_wonderland_librivox/alice_in_wonderland_librivox_archive.torrent | `c15fcd5b50b1a7f99b4cf4a049e03c7d5d5d1993` |

## Other facts worth asserting

- Debian: name `debian-13.8.0-amd64-netinst.iso`, length 794820608, piece length 262144, 3032 pieces, announce `http://bttracker.debian.org:6969/announce`, no announce-list, has `url-list`.
- Ubuntu: name `ubuntu-26.04.1-live-server-amd64.iso`, length 2927861760, piece length 262144, 11169 pieces, announce `https://torrent.ubuntu.com/announce`, 2 announce-list tiers.
- archive.org: name `alice_in_wonderland_librivox`, 106 files totalling 458775311 bytes, piece length 524288, 876 pieces, first file `AliceInWonderland_librivox.m4b` (87525736 bytes), 2 announce-list tiers. The info dict carries an extra non standard `collections` key, which must be kept in the info hash.

None of them is private. Content licenses: Debian and Ubuntu images are free software distributions; the LibriVox recording is public domain.
