# waypoint

A BitTorrent client built from scratch in Rust. It ships a CLI (`wp`) and a built-in MCP server, so an AI can drive it as easily as a person can.

## Goal

Learn BitTorrent by writing every protocol layer by hand: bencode, metainfo, trackers, the peer wire protocol, piece management and the DHT. Crates are used only for plumbing (async runtime, SHA-1, argument parsing, MCP transport), never for the protocol itself.

## Layout

| Crate | Package | What it holds |
| --- | --- | --- |
| `crates/bencode` | `bencode` | Bencode encode and decode. No dependencies. |
| `crates/core` | `waypoint-core` | Metainfo, magnets, trackers, peer wire, pieces, storage, DHT. |
| `crates/cli` | `waypoint` (binary `wp`) | The CLI that talks to the daemon, and later the `mcp` subcommand. |

Protocol parsing is pure functions over bytes. Sockets and disk live at the edges.

## Build plan

The working plan, with milestones 0 to 15, lives in [PLAN.md](PLAN.md). The short outline:

1. **Bencode.** Encode and decode by hand.
2. **Metainfo and magnets.** Parse .torrent files and magnet links, compute the info hash.
3. **Trackers.** HTTP and UDP announce.
4. **Peer wire protocol.** Handshake, message framing, choke and interest.
5. **Piece manager.** Rarest first, hash check, write to disk, resume.
6. **DHT and magnet metadata.** BEP 5 and BEP 9.
7. **Daemon, CLI and MCP server.**

Steps 1 to 5 give a working downloader for .torrent files.

## Build

```sh
cargo build
cargo test
```

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
