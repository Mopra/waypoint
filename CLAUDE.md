# waypoint

A BitTorrent client written from scratch in Rust, with a CLI (`wp`) and a built-in MCP server. See PLAN.md for the build plan.

## Architecture

- `crates/bencode`: bencode encode and decode. No dependencies, ever.
- `crates/core` (`waypoint-core`): metainfo, magnet, tracker, peer wire, piece manager, storage, DHT. One module each.
- `crates/cli` (`waypoint`, binary `wp`): clap CLI that talks to the daemon, plus an `mcp` subcommand.

Protocol parsing is pure functions over bytes, easy to unit test. Networking and disk IO stay at the edges and call into the pure code, never the other way round.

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
