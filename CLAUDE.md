# waypoint

A BitTorrent client written from scratch in Rust, with a CLI (`wp`) and a built-in MCP server. See PLAN.md for the build plan.

## Architecture

- `crates/bencode`: bencode encode and decode. No dependencies, ever.
- `crates/core` (`waypoint-core`): one module per protocol area (`metainfo`, `magnet`, `tracker`, `peer`, `pieces`, `storage`, `dht`), plus `limits` (every cap), `net` (dial, HTTP, rate), `engine` (session and torrent tasks) and `app` (commands and queries). The module tree is in PLAN.md section 3.2.
- `crates/cli` (`waypoint`, binary `wp`): clap CLI and MCP server, two thin adapters that talk to the daemon over local IPC.

Light Onion: protocol parsing is pure functions over bytes, easy to unit test. In a directory module, `mod.rs` is pure and `client.rs`, `conn.rs`, `disk.rs`, `node.rs` are the IO edge. Pure code never imports tokio, `std::fs` or socket types. Light CQRS: commands in `app::commands`, queries in `app::queries`, both adapters call only those.

## Rules

- Write the protocol yourself. Crates are allowed only for plumbing. Ask before adding anything not on this list, and never add a bencode, torrent or DHT crate. Approved:
  - `tokio`: async runtime, sockets, timers.
  - `sha1`: piece and info hashes.
  - `clap`: CLI argument parsing.
  - `rmcp`: MCP server over stdio.
  - `getrandom`: secure random bytes.
  - `rustls`, `tokio-rustls`, `webpki-roots` (ring provider): TLS for HTTPS trackers.
  - `serde`, `serde_json`: MCP payloads, IPC frames, config file.
  - `schemars`: MCP tool schemas, only if the chosen rmcp version needs it.
  - `cargo fuzz` with `libfuzzer-sys`: fuzzing, dev tool only, outside the workspace.
- Never use em dashes, en dashes or a double hyphen as punctuation, in code, comments, docs or commits.
- Run `cargo test` (and keep `cargo build` clean) before calling a build plan step done. Each step lands with tests, ideally against real .torrent files and BEP examples.
