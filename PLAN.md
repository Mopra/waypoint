# waypoint implementation plan

This file replaces the short build plan in README.md as the working plan. README.md points here, and CLAUDE.md carries the approved crate list from 4.6 and the module layout from 3.2.

Contents:

1. Goals and non-goals
2. Current state
3. Architecture
4. Security and encryption
5. Performance
6. MCP design
7. CLI design
8. Build plan (milestones 0 to 18)
9. Open source release
10. Open questions for the owner

## 1. Goals and non-goals

### Goals

- A very simple BitTorrent client. One binary, `wp`.
- Pure Rust. The protocol is written by hand. Crates are plumbing only.
- Terminal only. A daemon does the work, the CLI talks to it.
- AI first. An MCP server is built in (`wp mcp`), with the same abilities as the CLI.
- Fast. Targets are named in section 5 and measured, not assumed.
- Secure by default. Encrypted peer connections required by default, hard limits in every parser, no `unsafe`, no open network control port.
- Open source, published as a public repo under the GitHub account "Mopra".
- DRY, light CQRS and light Onion in the code structure.

### Non-goals

- No GUI, no web UI, no TUI dashboard.
- No RSS, no search, no plugins, no scripting hooks, no scheduler.
- No torrent creation command (tests build their own small torrents with a helper).
- No remote control over the network. The daemon is local only.
- No streaming or sequential playback mode.
- No anonymity claim. waypoint is not Tor or I2P, and does not hide your IP from the swarm (see section 4).
- No event sourcing, no separate read store, no database.

### Deferred, not rejected

These may come after version 1.0. They are listed so nobody builds them early.

- BitTorrent v2 (BEP 52), web seeds (BEP 19), fast extension (BEP 6), DHT security extension (BEP 42), hole punching (BEP 55), tracker scrape (BEP 48).
- A seeding policy: stop seeding after a seeding time, or by a rule set per torrent. A global `seed_ratio` setting exists (unset by default, so torrents seed forever); when set, a torrent that reaches it stops. Nothing else stops seeding except `wp pause` or `wp remove`.
- Automatic port mapping (UPnP, NAT-PMP).
- Local service discovery (BEP 14) is out on purpose: it is plaintext multicast on the LAN.

## 2. Current state

Checked against the code and git history on 2026-12-13, at commit `bda638a` on `main` (67 commits, pushed to `Mopra/waypoint`). Milestones 0 to 17 are implemented. Milestone 18 remains: tag `v0.1.0` to trigger the release workflow. No tag exists yet. The milestone sections below stay the source of truth for scope. Each now carries a Status line.

### 2.1 What is built, per crate and module

| Crate or area | Module | State |
| --- | --- | --- |
| `bencode` | `src/lib.rs` | Strict decoder, encoder, `decode_prefix`, raw dict value lookup, depth limit 64, and a per call cost budget that bounds decode memory. Zero dependencies. Tests in `crates/bencode/tests/bencode.rs`. |
| `waypoint-core` | `id.rs`, `limits.rs` | `InfoHash`, `PeerId`, hex helpers. Every size cap and timeout in one place. |
| | `testkit.rs`, `tests/fixtures/` | Seeded xorshift generator, torrent builder, fixture loader. Three real fixtures: Debian 13.8.0 netinst, Ubuntu 26.04.1 live server (both single file), and a LibriVox audiobook from archive.org (multi file, 106 files). |
| | `metainfo.rs`, `magnet.rs` | .torrent parsing with the info hash over the raw span, v2 only torrents refused. Magnet links in hex and base32 with `dn`, `tr` and `x.pe`. |
| | `tracker/` | HTTP, HTTPS and UDP announce (BEP 3, 7, 12, 15, 23), tiers with HTTPS first, UDP sockets opened lazily and refused under a proxy. |
| | `peer/mod.rs`, `peer/ext.rs` | Handshake and message codec. BEP 10 handshake, `ut_metadata` and `ut_pex`. |
| | `peer/mse.rs` | MSE/PE for both roles, hand written RC4 and 768-bit DH. `require` is the default. |
| | `peer/choke.rs`, `peer/conn.rs` | Choker with optimistic unchoke. One task per peer over any stream (TCP, uTP, MSE wrapped). |
| | `pieces.rs` | Bitfield, block bookkeeping, wanted pieces from file priorities, priority then rarest first picker, endgame. |
| | `storage/` | Path sanitising, piece to file spans, resume encoding, positional disk IO, verify. Per file selection with a per torrent parts file (`.waypoint.<infohash>.parts` in the torrent folder). Owned files only. |
| | `dht/` | BEP 5 KRPC, routing table, tokens, iterative lookups, and BEP 32 IPv6 with a second table and `want`. One UDP node per family, saved to `dht.dat`. |
| | `utp/` | BEP 29 codec, state machine, selective ack, LEDBAT. Socket driver on its own thread, waits out full UDP send buffers. |
| | `net/` | `dial.rs` (the single outbound path, bind address, proxy), `http.rs` (HTTP/1.1 with rustls), `socks5.rs` (RFC 1928 and 1929), `rate.rs` (token bucket). |
| | `engine/` | Session task and snapshot (`mod.rs`), per torrent orchestration with seeding, metadata fetch, PEX and DHT (`torrent.rs`), outbound transport choice and handshakes (`connect.rs`), inbound TCP (`listener.rs`), atomic resume and state files (`resume.rs`). |
| | `app/` | `Command` and `Query` types, validation, delete gate, download root confinement, settings with the proxy password redacted. |
| `waypoint` (`wp`) | `main.rs`, `render.rs` | Every subcommand from section 7, text and JSON output, a note when a setting needs a daemon restart. |
| | `ipc.rs`, `daemon.rs`, `config.rs` | Length prefixed JSON frames with token and version, Unix socket or named pipe, one daemon per data dir (lock file), auto start. |
| | `mcp.rs` | rmcp stdio server, 15 tools (8 read only), `--read-only`, tool annotations. |
| Tests | `crates/core/tests/` | Integration tests for DHT, engine (two and three engine loopback swarms), layering, metainfo, MSE, peer codec, pieces, SOCKS5, storage, testkit, tracker and uTP. On demand network tests for trackers and DHT. `crates/cli/tests/e2e.rs` drives the real binary. |
| Examples | `crates/core/examples/` | `fetch` (one download, then exit), `swarm_bench` (loopback throughput, TCP or uTP, plaintext or MSE), `startup_bench` (100 torrents with resume data). |
| Fuzzing | `fuzz/` | 14 `cargo fuzz` targets with seed corpora: bencode, metainfo, magnet, resume, path sanitising, peer handshake, peer decoder, extension messages, MSE initiator and receiver, KRPC, tracker HTTP and UDP, uTP packets. |
| CI | `.github/workflows/` | `ci.yml`: build, test, clippy, fmt on Windows, Linux and macOS, plus `cargo audit`, `cargo deny` and a weekly scheduled run. `fuzz.yml`: every target for an hour, weekly. `release.yml`: builds and publishes on a `v*` tag. All green. |

Other facts:

- Workspace: edition 2024, resolver 3, license `MIT OR Apache-2.0`. Crates are marked unpublished and dependency wildcards are denied.
- `#![forbid(unsafe_code)]` in all three crates. The layering test from 3.1 checks the pure modules, uTP included.
- README.md is rewritten for users. SECURITY.md, CONTRIBUTING.md, `deny.toml` and Dependabot are in place.

### 2.2 Measured

Loopback numbers are from `swarm_bench` in release mode on a shared dev machine. Treat them as plus or minus 20 percent.

| Measure | Result | Target (5.2) |
| --- | --- | --- |
| TCP, plaintext | 334 to 431 MiB/s | 200 |
| TCP, MSE | 244 to 283 MiB/s | 100 |
| uTP, plaintext | 94 to 153 MiB/s | none set |
| uTP, MSE | 84 to 129 MiB/s | 50 |
| Start with 100 torrents and valid resume data | Ready in 69 ms, 19 MiB resident when idle | Under 2 s, under 30 MiB |
| Real swarm: Debian netinst, `encryption = require` | 758 MiB in 44.8 s, about 17 MiB/s average, full verify passed | Completes |

Not measured: the qBittorrent comparison on a real line, full recheck speed, and memory with one 4 GiB torrent and 50 peers.

### 2.3 Hardening done

Two independent reviews, one on security and one on engine correctness, were run near the end. Every finding is fixed. The notable ones:

- Storage owns its files: it never truncates or overwrites a file it did not create.
- UNC, network and device paths are refused, checked on the raw argument.
- The download root cannot overlap the config or data directories, and its aliases are resolved first.
- Piece memory is reserved when a piece opens, so the memory cap holds under load.
- Peer connections are capped per IP and counted with drop guards, which fixed a connection slot leak.
- The peer address book evicts old entries, and inbound PEX is rate limited.
- Bencode decoding has a per call cost budget.
- Metadata fetch no longer stalls, and only the peer that sent bad metadata is blamed.
- Control frames go ahead of rate limited uploads, and unrequested blocks are refused.
- The daemon takes a lock per data dir, and writes its IPC token before it binds.

### 2.4 Known gaps

- IPv6 DHT is tested on `::1` only. It is unproven on the public internet, because the dev machine has no global IPv6.
- `bind_device` (Linux interface binding) is not built. `bind_address` is.
- Proxy, bind address, transport and listen port changes apply after a daemon restart. `wp config set` says so.
- The packet capture review of strict mode and the 24 hour soak run were not done.
- Interop with qBittorrent and Transmission was not tested directly, only through the public swarm.
- Web seeds (BEP 19) are not supported, as planned.
- The IPC frame decoder is not fuzzed. It lives in the binary crate, outside the fuzz harness.
- Fuzz runs were 5 minutes per target locally. The hour long runs happen weekly in CI.
- No tagged release yet.

## 3. Architecture

### 3.1 Light Onion

Three rings. Dependencies point inward only.

| Ring | What it holds | May import |
| --- | --- | --- |
| Inner: pure protocol and domain | Parsing, encoding, state machines, piece picking, path rules. Functions over bytes and plain types. No sockets, no files, no clock reads, no tokio. | `bencode`, `sha1`, `std` collections |
| Middle: commands and queries | The `Command`, `Query` and reply types, validation rules, and the functions that run them. | Inner ring, and the engine handle |
| Edge: IO | tokio sockets, disk, timers, the engine tasks, daemon IPC, CLI, MCP. | Everything inward |

Rules that keep this honest:

- Pure modules never import `tokio`, `std::net`, `std::fs` or the `engine`, `net` and `app` modules. A test in `crates/core/tests/layering.rs` reads the source files and fails if a pure file contains those imports.
- Time and randomness are passed in as arguments to pure code (a timestamp, a byte array). That makes every state machine testable with fixed inputs.
- Protocol state machines take bytes in and return bytes out plus events. The edge owns the socket and feeds them.

### 3.2 Module tree

```
crates/bencode/src/lib.rs        pure, zero dependencies

crates/core/src/
  lib.rs
  id.rs                          pure: InfoHash, PeerId, hex encode and decode
  limits.rs                      pure: every size cap and timeout, in one place
  testkit.rs                     test support: seeded generator, torrent builder, fixture loader
  metainfo.rs                    pure: .torrent parsing, info hash
  magnet.rs                      pure: magnet URI parsing
  tracker/
    mod.rs                       pure: announce URL, HTTP response, UDP packets, tier order
    client.rs                    edge: HTTP and UDP announce over net/
  peer/
    mod.rs                       pure: handshake, message codec
    ext.rs                       pure: extension handshake, ut_metadata, ut_pex
    mse.rs                       pure: RC4, DH, MSE handshake state machine
    choke.rs                     pure: choking and optimistic unchoke decisions
    conn.rs                      edge: one task per peer
  pieces.rs                      pure: bitfield, block bookkeeping, wanted pieces, rarest first, endgame
  storage/
    mod.rs                       pure: piece to file spans, .parts spans, path sanitising, resume encoding
    disk.rs                      edge: positional file IO, .parts file, hash jobs
  dht/
    mod.rs                       pure: KRPC messages, routing tables (IPv4 and IPv6), tokens
    node.rs                      edge: UDP socket tasks
  utp/
    mod.rs                       pure: uTP packet codec, connection state machine, LEDBAT
    socket.rs                    edge: shared UDP socket, demux, AsyncRead + AsyncWrite streams
  net/
    mod.rs
    dial.rs                      edge: the single place that opens outbound sockets
    http.rs                      edge: minimal HTTP/1.1 GET, optional TLS
    socks5.rs                    edge: SOCKS5 client (RFC 1928, RFC 1929)
    rate.rs                      pure: token bucket math (time passed in)
  engine/
    mod.rs                       edge: session task, owns all torrent state
    torrent.rs                   edge: per torrent orchestration
    connect.rs                   edge: outbound transport choice and handshakes
    listener.rs                  edge: inbound TCP
    resume.rs                    edge: load and save state files
  app/
    mod.rs
    model.rs                     plain types: TorrentId, TorrentStatus, PeerInfo, FileInfo, FilePriority, Settings
    commands.rs                  Command enum, validation, execute()
    queries.rs                   Query enum, run()

crates/cli/src/
  main.rs                        clap definition, maps arguments to Command or Query
  render.rs                      prints replies as text or JSON
  ipc.rs                         frame format, client, server
  daemon.rs                      starts the engine, serves IPC
  mcp.rs                         rmcp stdio server, maps tools to Command or Query
  config.rs                      config file and data directory paths
```

The seven modules from the original CLAUDE.md stay, one per protocol area. Some became directories so the pure part and the edge part sit side by side. The owner accepted the new modules (`app`, `engine`, `net`, `limits`, and the split into directories), and CLAUDE.md is updated to match. MSE and metadata exchange live inside `peer`. Four more modules exist since then:

- `utp/` for uTP (BEP 29). `mod.rs` is pure, `socket.rs` is the edge.
- `net/socks5.rs` for the SOCKS5 proxy client, an edge module behind `net/dial.rs`.
- `id.rs` for the shared identifier types `InfoHash` and `PeerId` and hex helpers. Pure.
- `testkit.rs` for test support shared by unit tests, integration tests and examples.

No new crates are added for layers. The rings are modules, checked by one test.

### 3.3 Light CQRS

- **Commands** change state: `AddTorrent`, `Pause`, `Resume`, `Remove`, `SetLimits`, `SetFilePriority`, `Recheck`, `SetConfig`, `Shutdown`. A command returns `Ok(())` or an error. `AddTorrent` returns the new `TorrentId` and nothing else. Commands never return status snapshots.
- **Queries** only read: `ListTorrents`, `TorrentStatus`, `Peers`, `Files`, `Trackers`, `Stats`, `GetConfig`, `Inspect`. A query never sends a message to a peer task, never opens a socket and never writes a file.
- **One model.** The engine task owns the state. After each change (at most a few times per second) it publishes an immutable snapshot (`Arc<Snapshot>` in a `tokio::sync::watch` channel). Queries read the snapshot. Commands go to the engine over a bounded `mpsc` channel.
- No event sourcing, no second store. The snapshot is a view of the same model, built in one function.

`Inspect` parses a .torrent file or magnet link and reports what is inside without adding it. It is pure and lets an agent look before it acts.

### 3.4 One command and query layer, two thin adapters

```
 wp add, wp list, ...            AI client (stdio)
        |                               |
   main.rs (clap)                  mcp.rs (rmcp)
        |                               |
        +========== Request ===========+        Request = Command or Query
                       |
                 ipc.rs client
                       |
        local socket or named pipe
                       |
                 ipc.rs server   (daemon.rs)
                       |
          app::commands::execute / app::queries::run
               |                    |
        engine (edge)        pure protocol code
```

- `wp mcp` is a second IPC client, exactly like the CLI. It does not embed an engine.
- The CLI and the MCP server each do two things only: turn their input into a `Request`, and turn the `Reply` into output. No validation, no rules, no path checks live in either adapter.
- All rules (download root confinement, limit ranges, delete gating) live in `app`, so both adapters get them for free.
- The `Request` and `Reply` types are defined once in `app` and reused for IPC frames and MCP tool results.

### 3.5 Files on disk

| What | Where | Format |
| --- | --- | --- |
| Config | `config.json` in the config directory | JSON, written by `wp config set` (needs `serde_json`, see 4.6) |
| Torrent copy | `torrents/<infohash>.torrent` in the data directory | Original bytes |
| Resume data | `torrents/<infohash>.resume` | bencode, our own crate. Holds the verified bitfield, file sizes and times, and file priorities. |
| Boundary bytes of skipped files | `.waypoint.<infohash>.parts` in the torrent's own download folder | Magic `WPPARTS1` and the info hash, then records of piece index, length and the whole piece. Created only when a boundary piece touches a skipped file. |
| DHT routing tables | `dht.dat` | bencode, IPv4 and IPv6 nodes |
| IPC token | `ipc.token` | 32 random bytes, hex |
| Log | `waypoint.log` | Plain text, size capped |

Directories come from environment variables, with no extra crate: `%LOCALAPPDATA%\waypoint` on Windows, `$XDG_DATA_HOME/waypoint` or `~/.local/share/waypoint` on Linux, `~/Library/Application Support/waypoint` on macOS.

The `.parts` file is named per torrent and sits in the torrent's download folder as a hidden file, so it travels with the data and is removed by `wp remove --delete-data`. A torrent may not contain a file of that name.

## 4. Security and encryption

This section says what waypoint can and cannot protect. It is written to avoid overpromising.

### 4.1 What "completely encrypted" can mean

Inside the public BitTorrent protocol, it cannot mean strong end to end confidentiality. The honest version:

| Who | What they can see, with every waypoint protection on |
| --- | --- |
| Peers in the swarm | Your IP address, your port, which torrent you are in, which pieces you have. Always. This is how BitTorrent works. |
| The tracker | Your IP, port, info hash and transfer counters. Always. |
| DHT nodes | Your IP and the info hashes you look up or announce. Always, when DHT is on. |
| Your ISP or a network observer, passive | With MSE: no readable BitTorrent bytes on peer connections, over TCP or uTP. They still see IP addresses, timing and volume. UDP tracker and DHT traffic is plaintext and names the info hash. |
| An active attacker on the path | Can defeat MSE for any torrent whose info hash they know. For public torrents the info hash is public. |

waypoint therefore promises this, and no more: peer connections are obfuscated with MSE by default, tracker traffic uses TLS where the tracker offers it, the control channel never leaves the machine, and a strict mode turns off every plaintext protocol. Hiding your IP needs a VPN or proxy, which waypoint supports but does not provide. The owner accepted this wording in place of "completely encrypted".

### 4.2 Peer traffic: MSE/PE

Message Stream Encryption (also called Protocol Encryption) is the de facto standard. It is not a BEP.

- Key exchange: Diffie-Hellman over a fixed 768-bit prime, generator 2.
- Cipher: RC4, keyed from SHA-1 of the shared secret and the info hash, first 1024 bytes of keystream discarded.
- The info hash is never sent in the clear. Random padding (0 to 512 bytes) hides the handshake length.
- MSE runs the same way over TCP and over uTP. The peer layer sees a byte stream either way.

What that is worth, stated plainly:

- RC4 is a broken cipher. 768-bit DH is within reach of a well funded attacker. There is no authentication of the peer and no integrity check on the stream.
- MSE is **obfuscation against passive inspection and throttling**. It is not modern cryptographic confidentiality.
- It does not hide your IP or the fact that you are sharing.
- Our DH and RC4 code will not be constant time. That is acceptable for an obfuscation layer and will be stated in SECURITY.md.

Settings:

| `encryption` value | Outbound | Inbound | Default |
| --- | --- | --- | --- |
| `require` | MSE with full RC4 stream only. No plaintext fallback. | Plaintext handshakes are dropped. | Yes (owner decision) |
| `prefer` | Try MSE, fall back to plaintext. | Both accepted. | No |

Cost of `require`: peers that have encryption disabled are lost. Most current clients support MSE, so the loss is expected to be small, but it is not measured yet. Milestone 9 records handshake failures by cause so the real number is known.

Piece integrity is separate from encryption. Every piece is checked against its SHA-1 hash from the metainfo before it counts as complete. SHA-1 has known collision attacks. A crafted torrent could hold two colliding pieces, but a peer cannot swap data in an honest torrent. BitTorrent v2 fixes this with SHA-256 and is deferred.

### 4.3 Trackers and DHT

| Channel | Encryption | Note |
| --- | --- | --- |
| HTTPS tracker | TLS | Preferred. Needs a TLS crate (4.6). The tracker hostname is still visible through DNS and SNI. |
| HTTP tracker | None | Info hash, port and counters in the clear. |
| UDP tracker (BEP 15) | None, by design | The protocol has no encrypted form. |
| DHT (BEP 5, BEP 32) | None, by design | Every lookup names the info hash to strangers, over IPv4 and IPv6 alike. |
| PEX (BEP 11) | Rides inside the peer connection | As protected as the peer connection itself. |

Within a tracker tier, HTTPS trackers are tried before HTTP and UDP ones. Redirects from HTTPS to HTTP are refused.

**Strict mode** (`privacy = "strict"`, opt in; the default is `"standard"`, owner decision):

- MSE required (cannot be lowered while strict).
- HTTPS trackers only. HTTP and UDP trackers are skipped.
- DHT off, on IPv4 and IPv6.
- PEX stays on, because it travels inside encrypted peer connections.
- uTP stays on. It carries the same MSE stream as TCP. Its packet headers are plaintext but hold only sequence numbers, window sizes and timestamps, no info hash.

What strict mode costs:

- Torrents whose trackers are all UDP or HTTP find no peers at all.
- Magnet links without an HTTPS tracker do not work, because fetching metadata needs peers and DHT is the usual way to find them.
- Fewer peers in general, so slower downloads.
- `wp status` must say why a torrent has no peers ("3 trackers skipped by strict mode"), so the user is not left guessing.

Strict mode depends on the approved TLS stack (4.6). Without TLS there is no encrypted tracker at all.

### 4.4 Network privacy options (in 1.0)

Both are in version 1.0 and land in milestone 17. Both go through `net/dial.rs`, the single function that opens outbound sockets. Peers, trackers, uTP and DHT all use it, so a rule set there cannot be bypassed by one forgotten call site.

- **Bind to an address** (`bind_address`). All sockets bind to the given local IP, typically the VPN interface address. That includes the UDP sockets for DHT, uTP and UDP trackers. If the bind fails because the VPN is down, nothing connects. There is no fallback to another interface. On Linux, `bind_device` (interface name) is also offered through tokio and is stronger. On Windows and macOS, binding the source address is the only tool available without `unsafe` or new crates, and the OS routing table still has the last word. The docs will say that a firewall rule is the real kill switch. DNS lookups for tracker hostnames use the system resolver and are not bound.
- **SOCKS5 proxy** (`proxy`). In 1.0 (owner decision). Hand written in `net/socks5.rs` (RFC 1928 and RFC 1929 are small). Peer and tracker TCP connections go through the proxy. Hostnames are resolved by the proxy to avoid DNS leaks. Inbound connections do not work behind a proxy.

**Everything UDP is off while a proxy is set:** UDP trackers, DHT (IPv4 and IPv6) and uTP. UDP over SOCKS5 is rarely supported, and a silent direct fallback would leak your real IP. Behind a proxy, a torrent uses TCP peers and HTTP or HTTPS trackers only. `wp status` and `get_settings` say so, and the docs state it next to the proxy setting.

### 4.5 Local security

- **Daemon IPC.** A Unix domain socket on Linux and macOS, in a directory created with mode 0700. A named pipe on Windows, created with `first_pipe_instance(true)` and `reject_remote_clients(true)`. Both come from tokio. The daemon never opens a TCP control port, and there is no setting to make it do so.
- **IPC token.** Setting a custom ACL on a Windows named pipe needs `unsafe`, which is forbidden. So on every platform the daemon writes 32 random bytes to `ipc.token` in the user's data directory (user only permissions) and each client must send it in its first frame. A wrong token closes the connection.
- **MCP over stdio only.** No HTTP or SSE transport. `wp mcp` logs to stderr and never prints anything but protocol frames on stdout.
- **Path traversal.** File paths from a torrent are untrusted. `storage::sanitise_path` (pure) rejects or rewrites: `..`, empty components, absolute paths, drive letters, backslashes and forward slashes inside a component, NUL and control characters, `:` (alternate data streams), trailing dots and spaces, Windows reserved names (`CON`, `NUL`, `COM1` and so on), and over long components. Before opening a file, the edge code checks that the resolved parent directory is still inside the download root, so a symlink cannot lead outside. Skipped files are never created, so their paths never touch the disk.
- **Download root.** Every torrent is stored under one configured root. A command may pick a subdirectory, never a path outside the root.
- **Parser limits.** Every length that comes from the network or a file is checked against a cap in `limits.rs` before any allocation. Starting values:

| Input | Cap |
| --- | --- |
| bencode nesting depth | 64 |
| .torrent file size | 32 MiB |
| Metadata size from peers (BEP 9) | 16 MiB |
| Peer message length | Largest of: bitfield size for this torrent, 16 KiB block plus header, 1 MiB for extension messages |
| Block size in a request | 16 KiB, larger requests drop the peer |
| Tracker response body | 1 MiB |
| DHT datagram | 2 KiB |
| uTP datagram | 2 KiB |
| IPC frame | 1 MiB |
| Peers per torrent, connections in total | 50, 200 (TCP and uTP counted together) |

- **Arithmetic.** Offsets and lengths use checked arithmetic. Slicing uses `get(..)`, never unchecked indexing on untrusted offsets. uTP sequence and ack numbers wrap at 16 bits and use wrapping arithmetic on purpose, in one helper.
- **No `unsafe`.** `#![forbid(unsafe_code)]` at the top of all three crates, from milestone 0.
- **No panics on input.** Parsers return `Result`. Clippy lints deny `unwrap`, `expect` and indexing in pure protocol modules.
- **Randomised and fuzz tests.** Every parser gets a randomised test in the normal test suite (a small seeded xorshift generator written in the test helpers, no crate): random bytes never panic, and `decode(encode(x)) == x`. `cargo fuzz` targets for bencode, the peer message codec, the MSE handshake, KRPC, uTP packets and tracker responses live in a `fuzz/` directory outside the workspace (approved, 4.6).
- **Hash before complete.** Blocks of a piece are held in memory until the piece is whole. It is hashed, and only a verified piece is written to its files and marked complete. Unverified data never reaches the final files or the `.parts` file. A peer that sends bad pieces is banned after 3 failures.
- **Swarm hygiene.** Handshake timeout, idle timeout, per IP connection limit, DHT query rate limit, DHT token check before accepting `announce_peer`, uTP connection id check and a cap on half open uTP connections.
- **Supply chain.** `cargo audit` and `cargo deny` run in CI. `deny.toml` holds a license allowlist and a ban list that names known bencode, torrent, DHT and uTP crates, so the "write the protocol yourself" rule is enforced by a machine.
- **Untrusted text.** Torrent names, file names, tracker messages and peer client names come from strangers. They are stripped of control characters and length capped before they reach the terminal or an MCP result (see section 6).

### 4.6 Crates beyond the original four: decided

Allowed from the start: tokio, sha1, clap, rmcp. The owner has decided on every crate in the table below. Anything not marked approved still needs a new decision before it is added.

Hand written under the "write the protocol yourself" rule, no crate needed: RC4, 768-bit modular exponentiation, the MSE handshake, uTP with LEDBAT congestion control, HTTP/1.1 GET, URL and percent encoding, hex and base32, SOCKS5, token bucket, logging, error types, platform directory lookup.

| Crate | Needed for | First needed | Without it | Status |
| --- | --- | --- | --- | --- |
| `getrandom` | Secure random bytes: DH private keys, MSE padding, peer id, DHT node id, uTP connection ids, tracker and IPC tokens. `std` has no stable random API, and reading the OS source by hand needs `unsafe` on Windows. | Milestone 3 (peer id), critical in 9 | No safe source of randomness. MSE cannot be done properly. | Approved. Tiny, widely audited. |
| `rustls`, `tokio-rustls`, `webpki-roots` | HTTPS trackers. TLS is far too large and risky to hand write. | Milestone 3 (can slip to 10) | HTTP and UDP trackers only. Strict mode is pointless. Many trackers today are HTTPS only. | Approved, with the `ring` crypto provider for simple builds on Windows. `webpki-roots` ships Mozilla's root list and avoids OS calls. |
| `serde`, `serde_json` | MCP tool arguments and results. rmcp uses serde for these in practice. Also the IPC frames and `config.json`, from one derive on the `app` types. | Milestone 6 | A hand written JSON codec, and the same types described twice. | Approved. They arrive with rmcp anyway. |
| `schemars` | JSON schemas for MCP tool parameters, as rmcp's tool macros expect. Confirm against the rmcp version chosen in milestone 7. | Milestone 7 | Hand written schemas for about 15 tools. | Approved, only if the chosen rmcp version needs it. |
| `libfuzzer-sys` through `cargo fuzz` | Coverage guided fuzzing. Development only, nightly toolchain, lives outside the workspace and never ships in `wp`. | Milestone 17 | Randomised tests only. | Approved as a dev tool, outside the workspace. |
| `sha2` | BitTorrent v2 (BEP 52). | Not in this plan | No v2. Hybrid torrents still work as v1. | Not approved. Decide if v2 is ever scheduled. |
| `bytes` | Reference counted buffers. Already a transitive dependency of tokio. | Milestone 16 at the earliest | `Arc<[u8]>` and a small buffer pool do the same job. | Not approved. Revisit only if profiling shows a need. |
| `proptest`, `criterion`, `tracing`, `anyhow`, `thiserror`, `toml`, `dirs`, `socket2` | Convenience. | Never | Small hand written code covers each. | Not approved. Do not add. |

`cargo audit` and `cargo deny` are CI tools, not dependencies of the code.

## 5. Performance

### 5.1 Design

- **Runtime.** tokio multi threaded runtime. One task per peer, one per torrent, one session task, one DHT task per address family, one uTP socket task, one TCP listener.
- **Request pipelining.** Each peer keeps a queue of outstanding block requests. Start at 16. From milestone 16 the depth follows the peer's measured rate (about one second of blocks, capped).
- **Piece picking.** Only wanted pieces are requested: a piece is wanted when any byte of it belongs to a file that is not skipped. Pieces of high priority files go before normal ones. Within a priority: rarest first, with a random pick for the first few pieces so a new download gets something to trade quickly. Partly downloaded pieces are finished before new ones are started. Endgame mode for the last wanted blocks: request them from several peers and send `cancel` when one arrives.
- **Choking.** Re-evaluated every 10 seconds: unchoke the 4 best peers by rate (download rate while leeching, upload rate while seeding). One optimistic unchoke, rotated every 30 seconds. A pure function in `peer/choke.rs`. TCP and uTP peers are ranked together.
- **uTP congestion control.** LEDBAT keeps uTP from filling the user's line: it backs off when one way delay rises above a 100 ms target. That makes uTP polite to other traffic, and it is also why TCP stays available as a transport.
- **Hashing off the async threads.** Piece hashes run in `spawn_blocking`, limited by a semaphore sized to the core count. The `sha1` crate uses CPU SHA extensions where present.
- **Buffers held once.** A received block is read from the socket straight into its place in the piece buffer. The finished piece buffer is passed by ownership to the hash job and then to the disk job. No copy between those steps. Outbound blocks are read from disk into a pooled buffer and written to the socket with a vectored write next to the 13 byte header.
- **Disk.** Positional IO (`read_at` and `write_at` on Unix, `seek_read` and `seek_write` on Windows, both safe `std` APIs), so there is no shared file cursor and no lock around seeks. File handles are cached with a cap. Files are sized up front with `File::set_len`. That is a sparse allocation on most file systems. True preallocation needs platform calls and is deferred.
- **Backpressure and memory caps.** All channels are bounded. Partial piece buffers are capped (starting value 128 MiB in total). When the disk queue is full, peer tasks stop requesting, so a fast network cannot outrun a slow disk and eat memory.
- **Fast resume.** The verified bitfield, file sizes, modification times and file priorities are saved in `<infohash>.resume`, written to a temp file, synced and renamed, every 30 seconds when changed and on clean shutdown. On start, a torrent whose files match its resume data is ready without hashing. After an unclean shutdown, only pieces the saved bitfield marks as missing are hashed.
- **Small things.** `TCP_NODELAY` on peer sockets, `have` messages batched per tick, rate limiting with one token bucket per direction, shared by TCP and uTP.

### 5.2 Targets

These are starting values. Milestone 16 measures them, and adjusts any that prove wrong with a written reason.

| Measure | Target |
| --- | --- |
| Loopback transfer between two waypoint instances, 4 GiB, `encryption = prefer` (plaintext), release build, NVMe | At least 200 MiB/s |
| Same, with MSE | At least 100 MiB/s |
| Same, with MSE, over uTP only | At least 50 MiB/s |
| Well seeded Linux ISO on a real line | Within 10 percent of qBittorrent's time on the same machine and line, three runs each, back to back |
| Full recheck of a 4 GiB torrent, 4 cores, NVMe | At least 400 MiB/s |
| Daemon start with 100 torrents and valid resume data | Ready in under 2 seconds, zero pieces rehashed |
| Memory, one active 4 GiB torrent with 50 peers | Under 200 MiB resident |
| Idle daemon, 100 seeding torrents, no peers | Under 30 MiB resident, CPU near zero |

### 5.3 Benchmark approach

1. **Local swarm.** `cargo run --release -p waypoint-core --example swarm_bench`. It generates a file of pseudo random data, builds a torrent for it with the test helper, starts two engines in one process with separate temp directories, connects them over loopback and prints MiB/s, wall time and the high water mark of the buffer pool. Flags pick the size, the encryption mode and the transport (TCP or uTP). Numbers are repeatable and need no network.
2. **Real swarm.** A written procedure: download a current Debian or Ubuntu ISO torrent with waypoint, then with qBittorrent, three runs each, alternating, same directory and disk. Record the times in the commit message of milestone 16.
3. **Regression guard.** The loopback benchmark runs with a small size (256 MiB) as an ignored test that CI can run on demand. It fails if throughput drops below half the last recorded figure.

## 6. MCP design

- **Transport.** stdio only, through `rmcp`. Started by the AI client as `wp mcp`.
- **Shape.** `wp mcp` is an IPC client of the daemon. Each tool maps to exactly one `Command` or `Query`. No logic in the adapter.
- **IDs.** A torrent is named by its info hash in hex. A unique prefix is accepted, like git.

### Read tools (queries)

| Tool | What it returns |
| --- | --- |
| `list_torrents` | All torrents: id, name, state, progress, rates. |
| `get_torrent` | Full status of one torrent, including why it has no peers if that is the case. |
| `list_peers` | Peers of one torrent: address, client, transport (TCP or uTP), encryption, rates, flags. |
| `list_files` | Files of one torrent: index, path, size, progress, priority (`skip`, `normal` or `high`). |
| `list_trackers` | Trackers of one torrent: URL, tier, last result, next announce. |
| `get_stats` | Session totals: rates, bytes up and down, connections, DHT node counts for IPv4 and IPv6. |
| `get_settings` | Current limits, encryption mode, privacy mode, transport, proxy state, download root. |
| `inspect_torrent` | Contents of a .torrent file or magnet link without adding it. |

### Write tools (commands)

| Tool | What it does |
| --- | --- |
| `add_torrent` | Adds a magnet link or a local .torrent path. Optional subdirectory under the download root. Optional `paused`. |
| `pause_torrent` | Pauses one torrent or all. |
| `resume_torrent` | Resumes one torrent or all. |
| `remove_torrent` | Removes a torrent. `delete_data` is gated, see below. |
| `set_limits` | Sets download and upload rate limits in KiB/s. 0 means unlimited. |
| `set_file_priority` | Sets one or more files of a torrent, by index, to `skip`, `normal` or `high`. |
| `recheck_torrent` | Rehashes the data of one torrent. |

### Safety for an agent driven client

- **Delete gate.** `remove_torrent` with `delete_data: true` fails unless `mcp.allow_delete_data` is `true` in the config. The default is `false`. The error tells the agent to ask the user to run `wp remove <id> --delete-data`. The gate is checked in `app::commands`, using the origin (CLI or MCP) carried in the request, not in the adapter.
- **Skip never deletes.** `set_file_priority` with `skip` stops further downloads for that file. Bytes already on disk stay where they are. Only `remove_torrent` with `delete_data` deletes data, so `set_file_priority` is not marked destructive.
- **Download root.** `add_torrent` accepts only a relative subdirectory. Absolute paths and `..` are rejected in `app::commands`. The same rule applies to the CLI.
- **No security settings over MCP.** There is no tool to change the download root, the encryption mode, the privacy mode, the transport, the bind address or the proxy. Those are changed by a person with `wp config set`.
- **Read only mode.** `wp mcp --read-only` registers the query tools only.
- **Tool annotations.** Read tools are marked read only. `remove_torrent` is marked destructive, so clients can ask the user to confirm.
- **Untrusted text.** Names and messages from the swarm are stripped of control characters, length capped and returned in clearly named fields (for example `name_from_torrent`). The tool descriptions say that these fields are data from strangers and must not be treated as instructions.
- **No fetching.** `add_torrent` does not download .torrent files from URLs. An agent that wants that can fetch the file itself and pass the path.
- **Local file reads.** A .torrent path given to `add_torrent` or `inspect_torrent` is size capped and parsed as bencode. Its contents are never echoed back raw.

## 7. CLI design

Global flag: `--json` prints the reply as JSON instead of text.

| Command | Kind | What it does |
| --- | --- | --- |
| `wp add <file or magnet> [--dir <sub>] [--paused]` | Command | Adds a torrent. Prints its id. |
| `wp pause <id or all>` | Command | Pauses. |
| `wp resume <id or all>` | Command | Resumes. |
| `wp remove <id> [--delete-data]` | Command | Removes. Asks for confirmation before deleting data unless `--yes` is given. |
| `wp limit [--down <KiB/s>] [--up <KiB/s>]` | Command | Sets rate limits. |
| `wp select <id> <file indexes> --skip\|--normal\|--high` | Command | Sets the priority of files, by the index `wp files` shows. Indexes are a list with ranges, for example `0,3,5-9`, or `all`. |
| `wp recheck <id>` | Command | Rehashes. |
| `wp config set <key> <value>` | Command | Changes a setting. |
| `wp list` | Query | One line per torrent. |
| `wp status [<id>]` | Query | Detail for one torrent, or session totals. |
| `wp peers <id>` | Query | Peer table, with transport and encryption per peer. |
| `wp files <id>` | Query | File table: index, path, size, progress, priority. |
| `wp trackers <id>` | Query | Tracker table. |
| `wp config get [<key>]` | Query | Shows settings. |
| `wp inspect <file or magnet>` | Query | Shows what a torrent contains. Works without a daemon. |
| `wp daemon` | Lifecycle | Runs the daemon in the foreground. Logs to stderr. |
| `wp stop` | Lifecycle | Asks the daemon to save state and exit. |
| `wp mcp [--read-only]` | Adapter | Runs the MCP server on stdio. |

To skip files before any byte arrives: `wp add <file> --paused`, then `wp select`, then `wp resume`. For a magnet link, the file list is known once metadata has arrived, so the torrent waits in the paused state with its metadata fetched.

Daemon lifecycle:

- `wp daemon` runs in the foreground, so it works under systemd, a Windows service wrapper or a terminal tab without extra code.
- Auto start (owner decision): any other command, `wp mcp` included, starts a detached daemon when none is reachable, then retries. `auto_start = false` in the config turns that off. Detaching uses `std` only (`creation_flags` on Windows, `process_group` on Unix).
- One daemon per user. A second `wp daemon` sees the live socket or pipe and exits with a clear message.
- The first IPC frame carries the token and a protocol version. A version mismatch tells the user to restart the daemon.
- On shutdown the daemon stops accepting commands, announces `stopped` to trackers with a short timeout, writes resume data and exits.

## 8. Build plan

### 8.1 BEP coverage

| BEP | Topic | Status | Milestone |
| --- | --- | --- | --- |
| 3 | Core protocol: bencode, metainfo, HTTP tracker, peer wire | In | 1 to 5, 8, 13 |
| 5 | DHT | In | 12 |
| 7 | IPv6 peers from trackers (`peers6`) | In | 3 |
| 9 | Metadata exchange, magnet links | In | 11 |
| 10 | Extension protocol | In | 11 |
| 11 | Peer exchange (PEX) | In | 11 |
| 12 | Multitracker (`announce-list`) | In | 2 (parse), 3 (tier logic) |
| 15 | UDP tracker | In | 10 |
| 20 | Peer id conventions (`-WP0001-`) | In | 3 |
| 23 | Compact peer lists | In | 3 |
| 27 | Private torrents (no DHT, no PEX) | In | 2 (flag), 11, 12 and 15 (obeyed) |
| 29 | uTP, with LEDBAT congestion control | In. Off while a proxy is set. | 14 |
| 32 | DHT over IPv6 | In. Off while a proxy is set. | 15 |
| MSE/PE | Peer encryption (not a BEP) | In | 9 |
| 6 | Fast extension | Deferred | |
| 14 | Local service discovery | Out on purpose | |
| 19 | Web seeds | Deferred | |
| 42 | DHT security extension | Deferred | |
| 48 | Tracker scrape | Deferred | |
| 52 | BitTorrent v2 | Deferred. Needs `sha2`. v2 only torrents are rejected with a clear error. Hybrid torrents work as v1. | |
| 55 | Hole punching | Deferred | |

### 8.2 Order, and what changed from README.md

The short outline in README.md has seven steps: bencode, metainfo and magnets, trackers, peer wire, piece manager, DHT and metadata, then daemon with CLI and MCP. This plan keeps that spine and makes these changes:

1. **Storage and verification come before the first download.** A download is not done until verified pieces are on disk. Storage is also fully testable offline, so it is cheap to land first.
2. **Daemon, CLI and MCP move up, right after the first download.** "AI first" is a headline goal. Every later feature then lands with its command, query and MCP tool in the same milestone, and can be tried by hand.
3. **Seeding comes before MSE.** MSE has two roles, initiator and receiver. The receiver needs the inbound listener that seeding brings. Seeding also gives real two instance swarm tests, which every later milestone uses.
4. **Magnet parsing moves next to metadata exchange.** A parsed magnet link is useless until BEP 9 and 10 exist.
5. **Trackers split in two.** HTTP first, because it is enough for a first download. UDP later.
6. **File selection, uTP and DHT over IPv6 moved into 1.0 (owner decision).** They were deferred. They now get milestones 13, 14 and 15, after DHT and before the performance pass. File selection touches the picker, storage, engine, `app`, CLI and MCP, so it lands once all of those exist instead of reshaping them while they are being built. uTP needs the peer layer and MSE to be finished, because it must carry both unchanged. IPv6 DHT extends the IPv4 DHT from milestone 12. Placing all three before the performance and hardening passes means those passes measure and fuzz them too. The old milestones 13, 14 and 15 (performance, hardening, release) became 16, 17 and 18.
7. **SOCKS5 is required for 1.0 (owner decision).** It was optional in the hardening milestone. It stays there, now as a required item, next to `bind_address`.
8. **Seeding has no stop ratio.** Milestone 8 seeds forever after completion (owner decision). A seeding policy is a post 1.0 item (section 1).

Each milestone ends with `cargo test` green, `cargo build` and `cargo clippy` clean, and one commit. Several milestones were built in parallel by different workers. The order above is the order of dependencies, not a strict queue.

### Milestone 0: Foundations

- **Status.** Done.
- **Scope.** `#![forbid(unsafe_code)]` in all three crates. Workspace lints (clippy, deny warnings). `crates/core/src/limits.rs`. The layering test from 3.1. A test helper module: seeded xorshift generator, and a builder that makes a small torrent (single file and multi file) from bytes in memory. A `tests/fixtures/` directory with three real .torrent files of freely licensed content (a Debian netinst ISO, an Ubuntu ISO, one multi file torrent). Open question 1 (new modules) is answered: accepted.
- **Going public (moved here from the release milestone, owner decision).** The repo is public from the start, so CI runs on three operating systems from the first commit. Details are in section 9.1.

| Task | Status |
| --- | --- |
| License decided as `MIT OR Apache-2.0`, `LICENSE-MIT` and `LICENSE-APACHE` added, workspace license and repository fields set | Done |
| `.horadric/` added to `.gitignore` | Done |
| README.md points at PLAN.md and has a License section | Done |
| Check the tree for secrets and personal paths, commit `Cargo.lock`, first commit | Done |
| Rename `master` to `main` | Done |
| Create the public repo `Mopra/waypoint` and push `main` | Done |
| CI with GitHub Actions on Windows, Linux and macOS | Done (build, test, clippy, fmt, audit, `cargo deny`, weekly scheduled run) |
| Test kit and three real fixtures | Done |

- **BEPs.** None.
- **Tests.** Layering test passes on the empty modules. Fixture files load as bytes.
- **Done when.** The three crates forbid `unsafe`, lints are on, fixtures are in place, the first commit exists, `github.com/Mopra/waypoint` is public on `main`, and CI is green on three operating systems.

### Milestone 1: Bencode

- **Status.** Done. A per call cost budget was added later to bound decode memory.
- **Scope.** `decode` and `encode` in `crates/bencode` (the existing signatures stay). Add `decode_prefix(input) -> (Value, bytes_used)` for messages with a binary tail (needed by BEP 9). Add a raw span lookup, for example `raw_dict_value(input, key) -> Option<&[u8]>`, so the info hash is computed over the original bytes and never over a re-encoding. Strict integers (no leading zeros, no `-0`, `i64` overflow is an error). Duplicate keys are an error. Unsorted keys are accepted on decode, and `encode` always writes sorted keys. Depth limit 64, with a new error variant.
- **BEPs.** 3 (bencoding section).
- **Tests.** Every example in BEP 3. Each error variant with its byte offset. Round trip on all fixtures (decode, encode, compare bytes). Randomised: random bytes never panic, `decode(encode(v)) == v` for random values. Deep nesting returns an error and does not overflow the stack.
- **Done when.** All fixtures round trip byte for byte and the crate still has zero dependencies.

### Milestone 2: Metainfo

- **Status.** Done.
- **Scope.** `metainfo.rs`: parse a .torrent into a `Metainfo` type. Fields: `announce`, `announce-list` (tiers), `info.name`, `piece length`, `pieces` (split into 20 byte hashes), `length` or `files`, `private`. Info hash is SHA-1 over the raw `info` span. Validation: piece count matches total length, piece length is non zero, paths are non empty. Detect v2 only torrents and return a clear "not supported" error. Add `sha1` to `waypoint-core`.
- **BEPs.** 3, 12 (parse), 27 (flag).
- **Tests.** Each fixture's info hash equals the hash published by the distributor or shown by a reference client. Single file and multi file layouts. Missing fields, wrong types, `pieces` length not a multiple of 20, totals that do not match. Randomised: random bytes never panic.
- **Done when.** `wp inspect <file>` prints name, info hash, size, piece count, files and trackers for every fixture. (`inspect` is pure and needs no daemon, so it can land now.)

### Milestone 3: HTTP tracker

- **Status.** Done, HTTPS included. The on demand network test passes.
- **Scope.** Pure, in `tracker/mod.rs`: build the announce URL (percent encoded `info_hash` and `peer_id`, `port`, `uploaded`, `downloaded`, `left`, `event`, `compact=1`, `numwant`, `key`), parse the response (`interval`, `min interval`, compact `peers`, `peers6`, the older dictionary peer list, `failure reason`, `warning message`), tier ordering with HTTPS first. Peer id as `-WP0001-` plus 12 random bytes. Edge: `net/dial.rs` (one function for outbound TCP, with timeouts), `net/http.rs` (HTTP/1.1 GET, `Connection: close`, `Accept-Encoding: identity`, `Content-Length` and chunked bodies, at most 3 redirects, never from HTTPS to HTTP, body cap), `tracker/client.rs`. Add tokio, `getrandom` and the rustls stack to `waypoint-core`.
- **BEPs.** 3, 7, 12, 20, 23.
- **Tests.** URL building against hand checked strings, including bytes that need escaping. Response parsing against captured real responses and the BEP 23 layout. Failure responses. An in test HTTP server on loopback for the client: normal, chunked, redirect, oversized body, slow server (timeout). One network test, marked `#[ignore]` and run on demand, announces to a real tracker for a fixture torrent.
- **Done when.** The on demand network test returns a non empty peer list for a fixture torrent, and the same over HTTPS.

### Milestone 4: Storage and verification

- **Status.** Done. Storage later gained owned files and the refusal of UNC, network and device paths.
- **Scope.** Pure, in `storage/mod.rs`: map a piece index and offset to file spans, `sanitise_path` with every rule from 4.5, resume data encode and decode (bencode). Pure, in `pieces.rs`: `Bitfield`, piece and block sizes including the short last piece. Edge, in `storage/disk.rs`: create directories and files under the download root, `set_len`, positional read and write, the "still inside the root" check, a verify function that hashes every piece with bounded `spawn_blocking` jobs and returns a bitfield.
- **BEPs.** 3.
- **Tests.** Span mapping across file boundaries, zero length files, single file and multi file. A table of hostile paths (`../x`, `C:\x`, `/etc/passwd`, `CON`, `a:b`, `x.` and more), each rejected or made safe, on every OS. Write then read back through temp directories. Verify: a torrent built by the test helper is complete when the data is intact, and marks exactly the damaged pieces when one byte is flipped. A symlink that points out of the root is refused (Unix test).
- **Done when.** Verifying intact data against a helper built torrent returns a full bitfield, and no hostile path writes outside the root.

### Milestone 5: Peer wire and first download

- **Status.** Done. `fetch` downloaded the Debian netinst from the public swarm and it passed a full verify.
- **Scope.** Pure, in `peer/mod.rs`: the 68 byte handshake, and a codec for `keep-alive`, `choke`, `unchoke`, `interested`, `not interested`, `have`, `bitfield`, `request`, `piece`, `cancel`, with length caps from `limits.rs`. An incremental decoder that takes a byte buffer and yields whole messages. Pure, in `pieces.rs`: availability counts, rarest first picker, block bookkeeping, request timeout and reassignment. Edge, in `peer/conn.rs`: one task per peer over any `AsyncRead + AsyncWrite` stream (so MSE and uTP can carry it later), handshake, info hash check, pipelined requests (depth 16), keep-alive, idle timeout. Edge, in `engine/torrent.rs`: announce, connect to peers up to the cap, assemble pieces in memory, hash off thread, write verified pieces, send `have`, ban peers after 3 bad pieces. A small seeder in the test helpers that serves a helper built torrent from memory. An example program, `fetch`, that downloads one .torrent to a directory and exits.
- **BEPs.** 3.
- **Tests.** Codec round trip for every message. Truncated and oversized frames. Wrong info hash in the handshake. Randomised: the decoder never panics, and any split of a valid byte stream yields the same messages. Picker: rarest piece chosen, partial pieces finished first, short last piece. Loopback: `fetch` downloads a multi file torrent from the test seeder and the data matches. A test seeder that sends a corrupt piece is banned and the download still completes from a second seeder.
- **Done when.** `cargo run -p waypoint-core --example fetch` downloads a real Linux ISO from the public swarm and the result passes a full verify.

### Milestone 6: Engine, commands and queries, daemon and CLI

- **Status.** Done. One daemon per data dir, guarded by a lock file.
- **Scope.** `app/model.rs`, `app/commands.rs`, `app/queries.rs` as in 3.3. `engine/mod.rs`: the session task that owns many torrents, the bounded command channel, the published snapshot. `engine/resume.rs`: save and load resume data, the torrent copy and the config, with atomic writes. `crates/cli`: `ipc.rs` (length prefixed JSON frames, token and version in the first frame, Unix socket and named pipe), `daemon.rs`, `config.rs`, `render.rs`, and every subcommand from section 7 except `mcp` and `select` (milestone 13). Download root confinement in `app`. Auto start. Graceful shutdown. Add `serde` and `serde_json`.
- **BEPs.** None new.
- **Tests.** `app` tests with a real engine and the test seeder: add, list, pause, resume, remove, remove with data. Commands return no snapshots (checked by their types). A subdirectory of `..` or an absolute path is rejected. IPC: round trip, wrong token, wrong version, oversized frame, two clients at once. Restart: stop the daemon mid download, start it, the torrent continues and no verified piece is hashed again. Unclean stop: only missing pieces are hashed. Auto start: a command with no daemon running starts one and succeeds. CLI: the existing `cli_definition_is_valid` test covers the grown definition, plus text and JSON rendering tests.
- **Done when.** In a terminal: `wp add <file>`, `wp list`, `wp status`, `wp pause`, `wp resume`, `wp stop`, then `wp list` again shows the torrent with its progress kept.

### Milestone 7: MCP server

- **Status.** Done. 14 tools here, 15 after milestone 13.
- **Scope.** `crates/cli/src/mcp.rs` with `rmcp` over stdio. The tools from section 6 except `set_file_priority` (milestone 13), 14 in total, each a direct mapping to one `Command` or `Query`. Request origin (CLI or MCP) carried in the IPC frame. The delete gate and the read only flag. Tool annotations. Cleaning of untrusted text in `app::queries`, so the CLI benefits too. Add `rmcp` (and `schemars` if this rmcp version needs it).
- **BEPs.** None.
- **Tests.** An in process MCP client lists the tools and gets exactly the expected names and schemas. One call per tool against a daemon with the test seeder. `remove_torrent` with `delete_data` is refused by default and allowed with the config flag. `--read-only` exposes 8 tools. A torrent whose name holds control characters and a very long string comes back cleaned. A test asserts that the set of MCP tools and the set of CLI subcommands cover the same `Command` and `Query` variants, apart from the listed exceptions (`SetConfig`, `Shutdown`).
- **Done when.** An AI client configured with `wp mcp` adds a legal torrent, reports its progress and pauses it, with no CLI use.

### Milestone 8: Seeding, inbound connections and choking

- **Status.** Partial. Waypoint to waypoint seeding over loopback is done. Upload to qBittorrent or Transmission was not tested directly.
- **Scope.** `engine/listener.rs`: accept inbound TCP on `listen_port`, match the handshake's info hash to a torrent. Serve `request` messages from disk, honour `cancel`. `peer/choke.rs`: the choking algorithm with optimistic unchoke. Interest tracking. `net/rate.rs` and the `SetLimits` command wired through. Seed forever after completion, until the user pauses or removes the torrent (owner decision; a stop policy is post 1.0). Announce `completed` and `stopped`. Replace the test seeder with real waypoint to waypoint tests where that is simpler.
- **BEPs.** 3.
- **Tests.** Choker: table driven cases for leeching and seeding, optimistic slot rotation, with time passed in. Two engines on loopback: A seeds, B downloads, data matches. Three engines: a new peer gets data through the optimistic slot. A request for a piece the seeder lacks, or over 16 KiB, drops the peer. Rate limit: a capped transfer stays within 10 percent of the cap. A completed torrent keeps seeding with no stop condition.
- **Done when.** One waypoint instance downloads a torrent fully from another over loopback, and a reference client (qBittorrent or Transmission) downloads from waypoint.

### Milestone 9: MSE encryption

- **Status.** Partial. MSE works with `require` as the default, and a real swarm download completed with it (758 MiB in 44.8 s). The written interop check with qBittorrent and Transmission set to forced encryption was not done.
- **Scope.** Pure, in `peer/mse.rs`: RC4, a fixed width 768-bit unsigned integer with modular exponentiation, the MSE handshake as a state machine for both roles (bytes in, bytes out, random bytes passed in), key derivation, pad handling, the resynchronisation scan for the verification constant, `crypto_provide` and `crypto_select`. Edge: wrap the peer stream in an RC4 reader and writer. Inbound: tell a plaintext handshake from MSE by the first bytes, find the torrent by the obfuscated info hash. The `encryption` setting with `require` as the default. Count handshake outcomes by cause and show them in `wp status`. Optional: send `supportcrypto=1` or `requirecrypto=1` to trackers.
- **BEPs.** None (MSE/PE is a de facto standard, specified outside the BEP series).
- **Tests.** RC4 against the RFC 6229 vectors. Modular exponentiation against values computed once with an independent tool and committed, plus identities (`g^(a*b)` equals both sides of a DH exchange). Initiator against receiver in memory, with every pad length from 0 to 512 at both ends sampled. Truncated and garbage handshakes fail cleanly and within the byte limits. Randomised: the state machine never panics. Two engines on loopback with `require` transfer a torrent. With `require`, a plaintext inbound handshake is dropped. Manual interoperability check, written down: download from and upload to qBittorrent and Transmission with their encryption set to forced.
- **Done when.** A real swarm download completes with `encryption = require`, and `wp peers` shows every connection as encrypted.

### Milestone 10: UDP tracker

- **Status.** Done.
- **Scope.** Pure, in `tracker/mod.rs`: `connect`, `announce` and `error` packets, connection id lifetime (one minute), retry schedule (15 seconds times 2 to the power n). Edge, in `tracker/client.rs`: one shared UDP socket, transaction id matching, timeouts. Skipped in strict mode and when a proxy is set. If TLS was not ready in milestone 3, HTTPS trackers land here.
- **BEPs.** 15.
- **Tests.** Packets byte for byte against the BEP 15 layouts. Wrong transaction id and short packets are ignored. An in test UDP tracker on loopback: normal, lost first packet (retry), expired connection id, error reply. One on demand network test against a real UDP tracker. Strict mode: a torrent with only UDP trackers reports "skipped by strict mode".
- **Done when.** A torrent that lists only UDP trackers downloads in standard mode.

### Milestone 11: Extension protocol, magnet links, metadata exchange and PEX

- **Status.** Done. Metadata fetch was later fixed so it does not stall, and inbound PEX is rate limited.
- **Scope.** Pure, in `peer/ext.rs`: the extension handshake (reserved bit, `m` dictionary, `metadata_size`, `v`), `ut_metadata` (request, data, reject, 16 KiB pieces, assembled metadata must hash to the info hash before it is parsed), `ut_pex` (added, dropped, flags, at most one message per minute, size caps). Pure, in `magnet.rs`: `xt=urn:btih:` in hex and base32, `dn`, `tr`, `x.pe`, percent decoding. Engine: a torrent can start in a "fetching metadata" state. Private torrents never use PEX. `add` accepts magnet links in the CLI and MCP.
- **BEPs.** 9, 10, 11, 27.
- **Tests.** The examples in BEP 9 and BEP 10. Magnet links in hex and base32, with and without trackers, malformed ones. `metadata_size` over the cap is refused. Metadata that does not match the info hash is discarded and the peer is dropped. Two engines on loopback: B adds a magnet link with A's address as `x.pe`, fetches metadata, then downloads. Three engines: C learns of A through PEX from B. A private torrent sends and accepts no PEX.
- **Done when.** `wp add "<magnet with a tracker>"` for a legal torrent fetches metadata and completes the download.

### Milestone 12: DHT

- **Status.** Done. The on demand network test bootstraps and finds peers.
- **Scope.** Pure, in `dht/mod.rs`: KRPC encode and decode (`ping`, `find_node`, `get_peers`, `announce_peer`, errors), compact node info, XOR distance, the routing table (160 buckets, 8 nodes each, good, questionable and bad nodes, bucket refresh), token creation and checking (secret rotated every 5 minutes, previous secret accepted), the iterative lookup as a state machine. Edge, in `dht/node.rs`: one UDP socket task, transaction matching, timeouts, inbound query rate limit, bootstrap from configurable routers, routing table saved to `dht.dat`. Engine: `get_peers` and `announce_peer` per torrent, the `port` peer message, the DHT reserved bit. Off for private torrents, in strict mode and when a proxy is set. Keep the address family out of the routing table and lookup types where it costs nothing, so milestone 15 can add IPv6 without a rewrite.
- **BEPs.** 5, 27.
- **Tests.** Every example packet in BEP 5, byte for byte in both directions. Routing table: insertion, full buckets, eviction of bad nodes, closest node search, with time passed in. Tokens: valid, expired, wrong IP. Lookup state machine driven by scripted replies. Randomised: datagrams never panic. Twenty nodes in one process on loopback: a peer announced at one node is found from another. One on demand network test: bootstrap and find peers for a fixture torrent's info hash.
- **Done when.** `wp add "<magnet with no trackers>"` for a legal, well seeded torrent finds peers, fetches metadata and completes.

### Milestone 13: File selection

- **Status.** Done. The parts file is per torrent, `.waypoint.<infohash>.parts` in the torrent's download folder (3.5), not under `torrents/`.
- **Scope.** Pure, in `app/model.rs`: `FilePriority` (`Skip`, `Normal`, `High`), one per file, `Normal` by default. Pure, in `pieces.rs`: a wanted bitfield built from the file priorities and the piece to file spans (a piece is wanted when any byte of it belongs to a file that is not skipped), a priority per piece (the highest of its files), and a picker that requests only wanted pieces, high before normal, rarest first within a priority. Pure, in `storage/mod.rs`: for each piece, which spans go to real files and which go to the `.parts` file, and the `.parts` index encode and decode. Edge, in `storage/disk.rs`: skipped files are never created. When a verified piece crosses into a skipped file, the bytes that belong to the skipped file are written to `torrents/<infohash>.parts` (3.5). Reads for serving peers and for verify combine the real files and `.parts`, so boundary pieces can still be verified and served. Changing a file from skip to normal or high creates it and moves its bytes out of `.parts`. Changing a file to skip never deletes bytes already on disk. Engine: a torrent is complete when every wanted piece is verified. It then announces `completed` and seeds. The `left` counter in announces counts wanted bytes only. Commands and queries: `SetFilePriority { id, files, priority }`, file priorities in the `Files` query, in resume data and in the snapshot. CLI: `wp select`, and priorities in `wp files`. MCP: the `set_file_priority` write tool, the 15th tool.
- **BEPs.** 3.
- **Tests.** Wanted bitfield: files that share pieces, zero length files, every file skipped, one file of one piece. Picker: high pieces before normal, no skipped only piece is ever requested. Storage: a skipped file never appears on disk; a boundary piece is written split between a real file and `.parts`, verifies, and is served back byte for byte; skip to normal rebuilds the file without fetching the boundary pieces again. Two engines on loopback: B skips one file of a multi file torrent, completes with the rest, and A reports B as having every piece B claims. Restart keeps the priorities and the `.parts` file. CLI parsing of index lists and ranges. MCP: `set_file_priority` round trip, and the tool coverage test from milestone 7 now includes `SetFilePriority`.
- **Done when.** On the multi file fixture torrent from the public swarm, `wp add --paused`, `wp select <id> <indexes> --skip`, `wp resume`: the skipped files never appear on disk, the rest completes and passes verify, and `wp list` shows the torrent as complete and seeding.

### Milestone 14: uTP

- **Status.** Partial. uTP works, with `transport = both` as the default and loopback swarms over uTP only. The written interop check against a reference client with TCP off was not done.
- **Scope.** Pure, in `utp/mod.rs`: the uTP version 1 packet header (`ST_DATA`, `ST_FIN`, `ST_STATE`, `ST_RESET`, `ST_SYN`), the selective ack extension, sequence and ack numbers with 16 bit wrapping, the connection state machine (connect, established, closing, reset, timeouts) with time passed in, a receive reorder buffer, RTT and timeout estimation, and LEDBAT congestion control (100 ms target delay, base delay history, window growth and decrease, halving on loss). Edge, in `utp/socket.rs`: one shared UDP socket on `listen_port`, demultiplexing by connection id and remote address, each connection exposed as an `AsyncRead + AsyncWrite` stream, so `peer/conn.rs` and MSE run over it unchanged. Engine: inbound accepts both TCP and uTP. Outbound follows the `transport` setting: `both` (default: try uTP first, fall back to TCP when uTP gets no reply within a short timeout) or `tcp` (no uTP). The uTP flag in PEX is read and set. Rate limits and connection caps count uTP peers. uTP is off while a proxy is set, because it is UDP (4.4). `wp peers` and `list_peers` show the transport.
- **BEPs.** 29.
- **Tests.** Header codec byte for byte against the BEP 29 layout. Sequence number wrapping at the 16 bit edge. The state machine driven by scripted packets: handshake, data, FIN, RESET, lost SYN, lost FIN. LEDBAT: table driven window changes for rising and falling delay and for loss, with time passed in. Selective ack encode and decode. Randomised: packets never panic, and the reorder buffer delivers any permutation in order. Loopback through a lossy test relay (drops, reorders and duplicates packets at a seeded rate): a byte stream arrives intact. Two engines over uTP only, with `encryption = require`, transfer a torrent. With a proxy set, no uTP socket is opened. Manual interoperability check, written down: download from and upload to qBittorrent and Transmission with TCP turned off on their side.
- **Done when.** A real swarm download completes with some peers on uTP shown in `wp peers`, and a reference client with TCP off downloads from waypoint.

### Milestone 15: DHT over IPv6

- **Status.** Partial. Built and tested on `::1`. Unproven on the public internet: the dev machine has no global IPv6.
- **Scope.** Pure, in `dht/mod.rs`: `nodes6` (38 byte compact IPv6 node info), 18 byte compact IPv6 peers in `values`, the `want` argument (`n4`, `n6`), and a second routing table for IPv6. Edge, in `dht/node.rs`: a second UDP socket on IPv6 when the host has a usable IPv6 address, bootstrap over IPv6, both tables saved in `dht.dat`. Engine: lookups run on both families and the peers are merged. Off under the same rules as the IPv4 DHT: private torrents, strict mode, proxy set.
- **BEPs.** 32, 27.
- **Tests.** The BEP 32 examples byte for byte. `want` handling in both directions. Compact IPv6 node and peer parsing, with wrong lengths refused. Twenty nodes on `::1`: a peer announced at one node is found from another. A host without IPv6 runs the IPv4 DHT alone with no errors. One on demand network test: bootstrap over IPv6 where the host supports it.
- **Done when.** On an IPv6 capable host, `wp status` shows IPv6 DHT nodes, and a magnet link with no trackers finds peers through the IPv6 DHT.

### Milestone 16: Performance pass

- **Status.** Done. Every measured target is met (2.2). Not measured: the qBittorrent comparison on a real line, full recheck speed, and memory with one 4 GiB torrent.
- **Scope.** Build `swarm_bench`. Measure every target in 5.2 before changing anything, over TCP and over uTP. Then, in order of measured gain: endgame mode, adaptive pipeline depth, buffer pool, vectored socket writes, batched `have`, file handle cache, parallel recheck, the uTP send path, lock and channel review under a profiler. Nothing is optimised without a number that shows the need.
- **BEPs.** None.
- **Tests.** Endgame: the last wanted blocks are requested from several peers and duplicates are cancelled (pure picker tests plus a loopback test with one slow seeder). Memory cap: a fast seeder and a throttled disk keep partial piece memory under the cap. The small loopback benchmark as an on demand regression test.
- **Done when.** Each target in 5.2 is met, or changed with a written reason and the measured number beside it.

### Milestone 17: Hardening pass

- **Status.** Partial. Done: 14 fuzz targets (5 minutes each locally, one hour each weekly in CI), the cap review, `bind_address`, SOCKS5 with UDP off, `cargo deny` and `cargo audit`, two independent reviews with every finding fixed (2.3). Missing: `bind_device` on Linux, the IPC frame fuzz target, the strict mode packet capture and the 24 hour soak run.
- **Scope.** `cargo fuzz` targets for bencode, metainfo, peer codec, MSE handshake, extension messages, KRPC (IPv4 and IPv6), uTP packets, tracker responses and IPC frames, each run for at least one hour, with every finding fixed and turned into a regression test. Review every cap in `limits.rs` against its use. Review strict mode end to end with a packet capture: no plaintext BitTorrent bytes leave the machine. `bind_address` (and `bind_device` on Linux) through `net/dial.rs`, for TCP and UDP sockets alike, with the no fallback rule. The SOCKS5 proxy in `net/socks5.rs`, required for 1.0: connect with and without username and password, remote hostname resolution, and every UDP feature (UDP trackers, DHT, uTP) switched off while it is set. `deny.toml` and `cargo audit` set up locally. A 24 hour soak run with several torrents: no growth in memory, no stuck tasks. Draft the threat model for SECURITY.md from section 4.
- **BEPs.** None.
- **Tests.** Regression tests from fuzz findings. Bind to an address that does not exist: nothing connects and the status says why. Strict mode: tracker and DHT tasks are never started (asserted in an engine test). SOCKS5: an in test SOCKS5 server, a transfer through it, authentication success and failure, hostnames sent to the proxy and never resolved locally, and proof that no UDP socket is opened.
- **Done when.** Fuzz targets run clean for an hour each, the soak run is flat, the packet capture in strict mode shows only TLS, MSE and uTP headers carrying MSE, and a transfer through a SOCKS5 proxy completes with no direct connection and no UDP traffic in the capture.

### Milestone 18: Open source release

- **Status.** Partial. README.md, CONTRIBUTING.md, SECURITY.md and the release workflow are in place. Remaining: tag `v0.1.0`.
See section 9.2. The repo itself is already public by then (milestone 0, section 9.1).

- **Done when.** README.md, CONTRIBUTING.md and SECURITY.md are in place, and a tagged release has downloadable binaries with checksums.

## 9. Open source release

The owner decided to publish the repo now instead of at the last milestone. The work is split in two: what happens in milestone 0, and what stays in milestone 18.

### 9.1 Going public, in milestone 0

1. **License. Done.** Dual licensed, `MIT OR Apache-2.0`, the Rust norm. Apache-2.0 adds a patent grant, MIT keeps it simple for everyone else. `LICENSE-MIT` and `LICENSE-APACHE` are in the repo root, and the workspace license field is set. README.md has a License section with the standard contribution clause.
2. **Housekeeping. Done.** `.horadric/` is in `.gitignore` (done). Commit `Cargo.lock`, because `wp` is a binary. Check the tree for secrets and personal paths before the first push.
3. **Branch rename. Done.** The local branch is `master` and the main branch is `main`. Rename before the first push: `git branch -m master main`.
4. **Create the repo. Repo created and pushed. Still to do: branch protection, private vulnerability reporting, Dependabot alerts, topics.** Public repo `waypoint` under the "Mopra" account, then push `main`. Turn on branch protection for `main` (CI must pass), private vulnerability reporting and Dependabot alerts. Add topics such as `bittorrent`, `rust`, `mcp`, `cli`.
5. **CI with GitHub Actions. Done and green, `cargo deny check` and the weekly scheduled run included. A weekly fuzz workflow runs every target for an hour.** On `windows-latest`, `ubuntu-latest` and `macos-latest`: `cargo build`, `cargo test`, `cargo clippy` with warnings denied, `cargo fmt` check. One Linux job for `cargo audit` and `cargo deny check`. A weekly scheduled audit run.

### 9.2 Release, in milestone 18

1. **README.md. Done.** Rewrite for users: what it is, install, quick start with the CLI, MCP setup snippet, the settings, and an honest security section taken from section 4 (what MSE is and is not, what peers and trackers see, what turns off behind a proxy). No "completely encrypted" claim without the qualifier.
2. **CONTRIBUTING.md.** The rules from CLAUDE.md in plain form: hand written protocol, the allowed crate list and how to propose a new one, pure code inside and IO at the edge, tests with every change, no `unsafe`, no em dashes.
3. **SECURITY.md.** Threat model, what is in and out of scope, how to report a vulnerability privately (GitHub private advisories), supported versions.
4. **Release binaries.** A workflow triggered by a `v*` tag builds `wp` in release mode for Windows x86_64, Linux x86_64, macOS arm64 and macOS x86_64, and attaches the archives and a SHA-256 checksum file to a GitHub release. GitHub release binaries are the only distribution channel. Nothing is published to crates.io (owner decision), so the package names `bencode` and `waypoint` can stay.
5. **First release.** Tag `v0.1.0` once CI is green. Not done yet (section 10).

**Legal note.** waypoint is a content neutral tool, like a web browser or an FTP client. It does not find, index or recommend content. The README will say so, and will say that users are responsible for what they share. All development, tests, benchmarks and examples in this repo use only legal torrents: Linux distribution images, public domain recordings and data generated by the test helpers. Real .torrent fixtures are limited to freely licensed content.

## 10. Open questions for the owner

All earlier questions are answered and folded into the plan: the extra crates (4.6), the license, going public in milestone 0, the README.md pointer, `.horadric/`, the new core modules (3.2), `encryption = require` and the honest wording (4.1, 4.2), strict mode as opt in (4.3), daemon auto start (7), GitHub release binaries only (9.2), seeding forever with a policy after 1.0 (section 1), file selection in 1.0 (milestone 13), uTP and IPv6 DHT in 1.0 (milestones 14 and 15), and SOCKS5 in 1.0 (milestone 17).

Open questions, none of them blocking:

1. **Tag v0.1.0 now?** Milestones 0 to 17 are in and CI is green. The gaps in 2.4 remain: no direct interop test with qBittorrent or Transmission, no soak run, no strict mode packet capture, IPv6 DHT unproven on the internet. Tag now and list them as known issues in the release notes, or close some first (the soak run and one interop check are the cheapest)?
2. **Confirm the outbound transport default.** The code ships `transport = "both"`: uTP first with a 3 second try, then TCP, as libtorrent does. TCP first is the alternative: simpler, and it reaches most of the swarm, but it ignores uTP's politer congestion control. Keep uTP first?
3. **Shape of the seeding policy (after 1.0).** A global `seed_ratio` exists, unset by default. Should a seeding time limit join it, whichever comes first? Global only, or with per torrent overrides? When a condition is met, stop the torrent (today's behaviour) or remove it, keeping the data?
4. **File selection at add time.** Files are selected with `wp add --paused`, `wp select`, `wp resume`. Should `wp add` and `add_torrent` also take a file list directly, for example `--only 0,3`? It saves a step for .torrent files but cannot work for magnet links before metadata arrives.
5. **Settings that need a restart.** Proxy, bind address, transport and listen port apply only after a daemon restart, and `wp config set` says so. Is that acceptable for 1.0, or should the daemon rebind live?
6. **`bind_device` on Linux.** Section 4.4 offers it, but it is not built. Build it before 1.0, or drop it from 4.4 and point at a firewall rule as the real kill switch?
