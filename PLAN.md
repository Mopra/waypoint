# waypoint implementation plan

This file replaces the short build plan in README.md as the working plan. README.md points here, and CLAUDE.md carries the approved crate list from 4.6.

Contents:

1. Goals and non-goals
2. Current state
3. Architecture
4. Security and encryption
5. Performance
6. MCP design
7. CLI design
8. Build plan (milestones 0 to 15)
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

- BitTorrent v2 (BEP 52), uTP (BEP 29), web seeds (BEP 19), fast extension (BEP 6), DHT over IPv6 (BEP 32), DHT security extension (BEP 42), hole punching (BEP 55), tracker scrape (BEP 48).
- Per file selection and priorities.
- Automatic port mapping (UPnP, NAT-PMP).
- Local service discovery (BEP 14) is out on purpose: it is plaintext multicast on the LAN.

## 2. Current state

Checked on the working tree. The scaffold is committed and pushed to `Mopra/waypoint` on branch `main`.

| Crate | What exists | What works | Tests |
| --- | --- | --- | --- |
| `crates/bencode` | `Value` enum (`Int`, `Bytes`, `List`, `Dict` over `BTreeMap`), `Error` enum with byte offsets, signatures for `decode` and `encode`. No dependencies. | Nothing. Both functions are `todo!()`. | 0 |
| `crates/core` (`waypoint-core`) | `lib.rs` declares seven modules: `dht`, `magnet`, `metainfo`, `peer`, `pieces`, `storage`, `tracker`. Each file is a one line doc comment. Depends only on `bencode`. | Nothing. | 0 |
| `crates/cli` (`waypoint`, binary `wp`) | clap definition with `add <source>` and `list`. Both print "not yet". Depends on clap, tokio and `waypoint-core`. | Argument parsing only. No daemon, no IPC, no `mcp` subcommand. | 1 (`cli_definition_is_valid`) |

Other facts:

- `cargo test` passes: 1 test in total. `cargo build` is clean.
- Workspace: edition 2024, resolver 3, license field `MIT OR Apache-2.0`, with `LICENSE-MIT` and `LICENSE-APACHE` in the repo root.
- Of the approved crates (4.6), clap and tokio are in use. The others are not added yet.
- No test fixtures, no `#![forbid(unsafe_code)]`. CI is being set up as part of milestone 0.
- `.horadric/` is untracked tool state and is listed in `.gitignore`.
- `crates/core/src/dht.rs` says it will hold metadata exchange (BEP 9). This plan moves BEP 9 to the peer module, because it is a peer wire extension, not a DHT feature.

Summary: the project is a compiling scaffold. Every milestone below starts from zero code in its area.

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
  limits.rs                      pure: every size cap and timeout, in one place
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
  pieces.rs                      pure: bitfield, block bookkeeping, rarest first, endgame
  storage/
    mod.rs                       pure: piece to file spans, path sanitising, resume encoding
    disk.rs                      edge: positional file IO, hash jobs
  dht/
    mod.rs                       pure: KRPC messages, routing table, tokens
    node.rs                      edge: UDP socket task
  net/
    dial.rs                      edge: the single place that opens outbound sockets
    http.rs                      edge: minimal HTTP/1.1 GET, optional TLS
    rate.rs                      pure: token bucket math (time passed in)
  engine/
    mod.rs                       edge: session task, owns all torrent state
    torrent.rs                   edge: per torrent orchestration
    listener.rs                  edge: inbound TCP
    resume.rs                    edge: load and save state files
  app/
    model.rs                     plain types: TorrentId, TorrentStatus, PeerInfo, FileInfo, Settings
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

The seven modules named in CLAUDE.md stay, one per protocol area. Some become directories so the pure part and the edge part sit side by side. Three modules are new: `app`, `engine` and `net`. MSE lives inside `peer`. This needs the owner's nod (open question 1).

No new crates are added for layers. The rings are modules, checked by one test.

### 3.3 Light CQRS

- **Commands** change state: `AddTorrent`, `Pause`, `Resume`, `Remove`, `SetLimits`, `Recheck`, `SetConfig`, `Shutdown`. A command returns `Ok(())` or an error. `AddTorrent` returns the new `TorrentId` and nothing else. Commands never return status snapshots.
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
| Resume data | `torrents/<infohash>.resume` | bencode, our own crate |
| DHT routing table | `dht.dat` | bencode |
| IPC token | `ipc.token` | 32 random bytes, hex |
| Log | `waypoint.log` | Plain text, size capped |

Directories come from environment variables, with no extra crate: `%LOCALAPPDATA%\waypoint` on Windows, `$XDG_DATA_HOME/waypoint` or `~/.local/share/waypoint` on Linux, `~/Library/Application Support/waypoint` on macOS.

## 4. Security and encryption

This section says what waypoint can and cannot protect. It is written to avoid overpromising.

### 4.1 What "completely encrypted" can mean

Inside the public BitTorrent protocol, it cannot mean strong end to end confidentiality. The honest version:

| Who | What they can see, with every waypoint protection on |
| --- | --- |
| Peers in the swarm | Your IP address, your port, which torrent you are in, which pieces you have. Always. This is how BitTorrent works. |
| The tracker | Your IP, port, info hash and transfer counters. Always. |
| DHT nodes | Your IP and the info hashes you look up or announce. Always, when DHT is on. |
| Your ISP or a network observer, passive | With MSE: no readable BitTorrent bytes on peer connections. They still see IP addresses, timing and volume. UDP tracker and DHT traffic is plaintext and names the info hash. |
| An active attacker on the path | Can defeat MSE for any torrent whose info hash they know. For public torrents the info hash is public. |

waypoint therefore promises this, and no more: peer connections are obfuscated with MSE by default, tracker traffic uses TLS where the tracker offers it, the control channel never leaves the machine, and a strict mode turns off every plaintext protocol. Hiding your IP needs a VPN or proxy, which waypoint supports but does not provide.

### 4.2 Peer traffic: MSE/PE

Message Stream Encryption (also called Protocol Encryption) is the de facto standard. It is not a BEP.

- Key exchange: Diffie-Hellman over a fixed 768-bit prime, generator 2.
- Cipher: RC4, keyed from SHA-1 of the shared secret and the info hash, first 1024 bytes of keystream discarded.
- The info hash is never sent in the clear. Random padding (0 to 512 bytes) hides the handshake length.

What that is worth, stated plainly:

- RC4 is a broken cipher. 768-bit DH is within reach of a well funded attacker. There is no authentication of the peer and no integrity check on the stream.
- MSE is **obfuscation against passive inspection and throttling**. It is not modern cryptographic confidentiality.
- It does not hide your IP or the fact that you are sharing.
- Our DH and RC4 code will not be constant time. That is acceptable for an obfuscation layer and will be stated in SECURITY.md.

Settings:

| `encryption` value | Outbound | Inbound | Default |
| --- | --- | --- | --- |
| `require` | MSE with full RC4 stream only. No plaintext fallback. | Plaintext handshakes are dropped. | Yes |
| `prefer` | Try MSE, fall back to plaintext. | Both accepted. | No |

Cost of `require`: peers that have encryption disabled are lost. Most current clients support MSE, so the loss is expected to be small, but it is not measured yet. Milestone 9 records handshake failures by cause so the real number is known.

Piece integrity is separate from encryption. Every piece is checked against its SHA-1 hash from the metainfo before it counts as complete. SHA-1 has known collision attacks. A crafted torrent could hold two colliding pieces, but a peer cannot swap data in an honest torrent. BitTorrent v2 fixes this with SHA-256 and is deferred.

### 4.3 Trackers and DHT

| Channel | Encryption | Note |
| --- | --- | --- |
| HTTPS tracker | TLS | Preferred. Needs a TLS crate (4.6). The tracker hostname is still visible through DNS and SNI. |
| HTTP tracker | None | Info hash, port and counters in the clear. |
| UDP tracker (BEP 15) | None, by design | The protocol has no encrypted form. |
| DHT (BEP 5) | None, by design | Every lookup names the info hash to strangers. |
| PEX (BEP 11) | Rides inside the peer connection | As protected as the peer connection itself. |

Within a tracker tier, HTTPS trackers are tried before HTTP and UDP ones. Redirects from HTTPS to HTTP are refused.

**Strict mode** (`privacy = "strict"`, default is `"standard"`):

- MSE required (cannot be lowered while strict).
- HTTPS trackers only. HTTP and UDP trackers are skipped.
- DHT off.
- PEX stays on, because it travels inside encrypted peer connections.

What strict mode costs:

- Torrents whose trackers are all UDP or HTTP find no peers at all.
- Magnet links without an HTTPS tracker do not work, because fetching metadata needs peers and DHT is the usual way to find them.
- Fewer peers in general, so slower downloads.
- `wp status` must say why a torrent has no peers ("3 trackers skipped by strict mode"), so the user is not left guessing.

Strict mode depends on the approved TLS stack (4.6). Without TLS there is no encrypted tracker at all.

### 4.4 Network privacy options (later, optional)

Both go through `net/dial.rs`, the single function that opens outbound sockets. Peers, trackers and DHT all use it, so a rule set there cannot be bypassed by one forgotten call site.

- **Bind to an address** (`bind_address`). All sockets bind to the given local IP, typically the VPN interface address. If the bind fails because the VPN is down, nothing connects. There is no fallback to another interface. On Linux, `bind_device` (interface name) is also offered through tokio and is stronger. On Windows and macOS, binding the source address is the only tool available without `unsafe` or new crates, and the OS routing table still has the last word. The docs will say that a firewall rule is the real kill switch. DNS lookups for tracker hostnames use the system resolver and are not bound.
- **SOCKS5 proxy** (`proxy`). Hand written (RFC 1928 and RFC 1929 are small). Peer and tracker TCP connections go through the proxy. Hostnames are resolved by the proxy to avoid DNS leaks. UDP trackers and DHT are switched off while a proxy is set, because UDP over SOCKS5 is rarely supported and a silent direct fallback would leak. Inbound connections do not work behind a proxy.

### 4.5 Local security

- **Daemon IPC.** A Unix domain socket on Linux and macOS, in a directory created with mode 0700. A named pipe on Windows, created with `first_pipe_instance(true)` and `reject_remote_clients(true)`. Both come from tokio. The daemon never opens a TCP control port, and there is no setting to make it do so.
- **IPC token.** Setting a custom ACL on a Windows named pipe needs `unsafe`, which is forbidden. So on every platform the daemon writes 32 random bytes to `ipc.token` in the user's data directory (user only permissions) and each client must send it in its first frame. A wrong token closes the connection.
- **MCP over stdio only.** No HTTP or SSE transport. `wp mcp` logs to stderr and never prints anything but protocol frames on stdout.
- **Path traversal.** File paths from a torrent are untrusted. `storage::sanitise_path` (pure) rejects or rewrites: `..`, empty components, absolute paths, drive letters, backslashes and forward slashes inside a component, NUL and control characters, `:` (alternate data streams), trailing dots and spaces, Windows reserved names (`CON`, `NUL`, `COM1` and so on), and over long components. Before opening a file, the edge code checks that the resolved parent directory is still inside the download root, so a symlink cannot lead outside.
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
| IPC frame | 1 MiB |
| Peers per torrent, connections in total | 50, 200 |

- **Arithmetic.** Offsets and lengths use checked arithmetic. Slicing uses `get(..)`, never unchecked indexing on untrusted offsets.
- **No `unsafe`.** `#![forbid(unsafe_code)]` at the top of all three crates, from milestone 0.
- **No panics on input.** Parsers return `Result`. Clippy lints deny `unwrap`, `expect` and indexing in pure protocol modules.
- **Randomised and fuzz tests.** Every parser gets a randomised test in the normal test suite (a small seeded xorshift generator written in the test helpers, no crate): random bytes never panic, and `decode(encode(x)) == x`. `cargo fuzz` targets for bencode, the peer message codec, the MSE handshake, KRPC and tracker responses live in a `fuzz/` directory outside the workspace (approved, 4.6).
- **Hash before complete.** Blocks of a piece are held in memory until the piece is whole. It is hashed, and only a verified piece is written to its file and marked complete. Unverified data never reaches the final files. A peer that sends bad pieces is banned after 3 failures.
- **Swarm hygiene.** Handshake timeout, idle timeout, per IP connection limit, DHT query rate limit, DHT token check before accepting `announce_peer`.
- **Supply chain.** `cargo audit` and `cargo deny` run in CI. `deny.toml` holds a license allowlist and a ban list that names known bencode, torrent and DHT crates, so the "write the protocol yourself" rule is enforced by a machine.
- **Untrusted text.** Torrent names, file names, tracker messages and peer client names come from strangers. They are stripped of control characters and length capped before they reach the terminal or an MCP result (see section 6).

### 4.6 Crates beyond the original four: decided

Allowed from the start: tokio, sha1, clap, rmcp. The owner has decided on every crate in the table below. Anything not marked approved still needs a new decision before it is added.

Hand written under the "write the protocol yourself" rule, no crate needed: RC4, 768-bit modular exponentiation, the MSE handshake, HTTP/1.1 GET, URL and percent encoding, hex and base32, SOCKS5, token bucket, logging, error types, platform directory lookup.

| Crate | Needed for | First needed | Without it | Status |
| --- | --- | --- | --- | --- |
| `getrandom` | Secure random bytes: DH private keys, MSE padding, peer id, DHT node id, tracker and IPC tokens. `std` has no stable random API, and reading the OS source by hand needs `unsafe` on Windows. | Milestone 3 (peer id), critical in 9 | No safe source of randomness. MSE cannot be done properly. | Approved. Tiny, widely audited. |
| `rustls`, `tokio-rustls`, `webpki-roots` | HTTPS trackers. TLS is far too large and risky to hand write. | Milestone 3 (can slip to 10) | HTTP and UDP trackers only. Strict mode is pointless. Many trackers today are HTTPS only. | Approved, with the `ring` crypto provider for simple builds on Windows. `webpki-roots` ships Mozilla's root list and avoids OS calls. |
| `serde`, `serde_json` | MCP tool arguments and results. rmcp uses serde for these in practice. Also the IPC frames and `config.json`, from one derive on the `app` types. | Milestone 6 | A hand written JSON codec, and the same types described twice. | Approved. They arrive with rmcp anyway. |
| `schemars` | JSON schemas for MCP tool parameters, as rmcp's tool macros expect. Confirm against the rmcp version chosen in milestone 7. | Milestone 7 | Hand written schemas for about 14 tools. | Approved, only if the chosen rmcp version needs it. |
| `libfuzzer-sys` through `cargo fuzz` | Coverage guided fuzzing. Development only, nightly toolchain, lives outside the workspace and never ships in `wp`. | Milestone 14 | Randomised tests only. | Approved as a dev tool, outside the workspace. |
| `sha2` | BitTorrent v2 (BEP 52). | Not in this plan | No v2. Hybrid torrents still work as v1. | Not approved. Decide if v2 is ever scheduled. |
| `bytes` | Reference counted buffers. Already a transitive dependency of tokio. | Milestone 13 at the earliest | `Arc<[u8]>` and a small buffer pool do the same job. | Not approved. Revisit only if profiling shows a need. |
| `proptest`, `criterion`, `tracing`, `anyhow`, `thiserror`, `toml`, `dirs`, `socket2` | Convenience. | Never | Small hand written code covers each. | Not approved. Do not add. |

`cargo audit` and `cargo deny` are CI tools, not dependencies of the code.

## 5. Performance

### 5.1 Design

- **Runtime.** tokio multi threaded runtime. One task per peer, one per torrent, one session task, one DHT task, one listener.
- **Request pipelining.** Each peer keeps a queue of outstanding block requests. Start at 16. From milestone 13 the depth follows the peer's measured rate (about one second of blocks, capped).
- **Piece picking.** Rarest first, with a random pick for the first few pieces so a new download gets something to trade quickly. Partly downloaded pieces are finished before new ones are started. Endgame mode for the last blocks: request them from several peers and send `cancel` when one arrives.
- **Choking.** Re-evaluated every 10 seconds: unchoke the 4 best peers by rate (download rate while leeching, upload rate while seeding). One optimistic unchoke, rotated every 30 seconds. A pure function in `peer/choke.rs`.
- **Hashing off the async threads.** Piece hashes run in `spawn_blocking`, limited by a semaphore sized to the core count. The `sha1` crate uses CPU SHA extensions where present.
- **Buffers held once.** A received block is read from the socket straight into its place in the piece buffer. The finished piece buffer is passed by ownership to the hash job and then to the disk job. No copy between those steps. Outbound blocks are read from disk into a pooled buffer and written to the socket with a vectored write next to the 13 byte header.
- **Disk.** Positional IO (`read_at` and `write_at` on Unix, `seek_read` and `seek_write` on Windows, both safe `std` APIs), so there is no shared file cursor and no lock around seeks. File handles are cached with a cap. Files are sized up front with `File::set_len`. That is a sparse allocation on most file systems. True preallocation needs platform calls and is deferred.
- **Backpressure and memory caps.** All channels are bounded. Partial piece buffers are capped (starting value 128 MiB in total). When the disk queue is full, peer tasks stop requesting, so a fast network cannot outrun a slow disk and eat memory.
- **Fast resume.** The verified bitfield, file sizes and modification times are saved in `<infohash>.resume`, written to a temp file, synced and renamed, every 30 seconds when changed and on clean shutdown. On start, a torrent whose files match its resume data is ready without hashing. After an unclean shutdown, only pieces the saved bitfield marks as missing are hashed.
- **Small things.** `TCP_NODELAY` on peer sockets, `have` messages batched per tick, rate limiting with one token bucket per direction.

### 5.2 Targets

These are starting values. Milestone 13 measures them, and adjusts any that prove wrong with a written reason.

| Measure | Target |
| --- | --- |
| Loopback transfer between two waypoint instances, 4 GiB, `encryption = prefer` (plaintext), release build, NVMe | At least 200 MiB/s |
| Same, with MSE | At least 100 MiB/s |
| Well seeded Linux ISO on a real line | Within 10 percent of qBittorrent's time on the same machine and line, three runs each, back to back |
| Full recheck of a 4 GiB torrent, 4 cores, NVMe | At least 400 MiB/s |
| Daemon start with 100 torrents and valid resume data | Ready in under 2 seconds, zero pieces rehashed |
| Memory, one active 4 GiB torrent with 50 peers | Under 200 MiB resident |
| Idle daemon, 100 seeding torrents, no peers | Under 30 MiB resident, CPU near zero |

### 5.3 Benchmark approach

1. **Local swarm.** `cargo run --release -p waypoint-core --example swarm_bench`. It generates a file of pseudo random data, builds a torrent for it with the test helper, starts two engines in one process with separate temp directories, connects them over loopback and prints MiB/s, wall time and the high water mark of the buffer pool. Flags pick the size and the encryption mode. Numbers are repeatable and need no network.
2. **Real swarm.** A written procedure: download a current Debian or Ubuntu ISO torrent with waypoint, then with qBittorrent, three runs each, alternating, same directory and disk. Record the times in the commit message of milestone 13.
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
| `list_peers` | Peers of one torrent: address, client, encryption, rates, flags. |
| `list_files` | Files of one torrent: path, size, progress. |
| `list_trackers` | Trackers of one torrent: URL, tier, last result, next announce. |
| `get_stats` | Session totals: rates, bytes up and down, connections, DHT node count. |
| `get_settings` | Current limits, encryption mode, privacy mode, download root. |
| `inspect_torrent` | Contents of a .torrent file or magnet link without adding it. |

### Write tools (commands)

| Tool | What it does |
| --- | --- |
| `add_torrent` | Adds a magnet link or a local .torrent path. Optional subdirectory under the download root. Optional `paused`. |
| `pause_torrent` | Pauses one torrent or all. |
| `resume_torrent` | Resumes one torrent or all. |
| `remove_torrent` | Removes a torrent. `delete_data` is gated, see below. |
| `set_limits` | Sets download and upload rate limits in KiB/s. 0 means unlimited. |
| `recheck_torrent` | Rehashes the data of one torrent. |

### Safety for an agent driven client

- **Delete gate.** `remove_torrent` with `delete_data: true` fails unless `mcp.allow_delete_data` is `true` in the config. The default is `false`. The error tells the agent to ask the user to run `wp remove <id> --delete-data`. The gate is checked in `app::commands`, using the origin (CLI or MCP) carried in the request, not in the adapter.
- **Download root.** `add_torrent` accepts only a relative subdirectory. Absolute paths and `..` are rejected in `app::commands`. The same rule applies to the CLI.
- **No security settings over MCP.** There is no tool to change the download root, the encryption mode, the privacy mode, the bind address or the proxy. Those are changed by a person with `wp config set`.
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
| `wp recheck <id>` | Command | Rehashes. |
| `wp config set <key> <value>` | Command | Changes a setting. |
| `wp list` | Query | One line per torrent. |
| `wp status [<id>]` | Query | Detail for one torrent, or session totals. |
| `wp peers <id>` | Query | Peer table. |
| `wp files <id>` | Query | File table. |
| `wp trackers <id>` | Query | Tracker table. |
| `wp config get [<key>]` | Query | Shows settings. |
| `wp inspect <file or magnet>` | Query | Shows what a torrent contains. Works without a daemon. |
| `wp daemon` | Lifecycle | Runs the daemon in the foreground. Logs to stderr. |
| `wp stop` | Lifecycle | Asks the daemon to save state and exit. |
| `wp mcp [--read-only]` | Adapter | Runs the MCP server on stdio. |

Daemon lifecycle:

- `wp daemon` runs in the foreground, so it works under systemd, a Windows service wrapper or a terminal tab without extra code.
- Recommended default: any other command starts a detached daemon when none is reachable, then retries. `auto_start = false` in the config turns that off. Detaching uses `std` only (`creation_flags` on Windows, `process_group` on Unix).
- One daemon per user. A second `wp daemon` sees the live socket or pipe and exits with a clear message.
- The first IPC frame carries the token and a protocol version. A version mismatch tells the user to restart the daemon.
- On shutdown the daemon stops accepting commands, announces `stopped` to trackers with a short timeout, writes resume data and exits.

## 8. Build plan

### 8.1 BEP coverage

| BEP | Topic | Status | Milestone |
| --- | --- | --- | --- |
| 3 | Core protocol: bencode, metainfo, HTTP tracker, peer wire | In | 1 to 5, 8 |
| 5 | DHT | In, IPv4 only | 12 |
| 7 | IPv6 peers from trackers (`peers6`) | In | 3 |
| 9 | Metadata exchange, magnet links | In | 11 |
| 10 | Extension protocol | In | 11 |
| 11 | Peer exchange (PEX) | In | 11 |
| 12 | Multitracker (`announce-list`) | In | 2 (parse), 3 (tier logic) |
| 15 | UDP tracker | In | 10 |
| 20 | Peer id conventions (`-WP0001-`) | In | 3 |
| 23 | Compact peer lists | In | 3 |
| 27 | Private torrents (no DHT, no PEX) | In | 2 (flag), 11 and 12 (obeyed) |
| MSE/PE | Peer encryption (not a BEP) | In | 9 |
| 6 | Fast extension | Deferred | |
| 14 | Local service discovery | Out on purpose | |
| 19 | Web seeds | Deferred | |
| 29 | uTP | Deferred. Costs the peers that only speak uTP. TCP reaches most of the swarm. | |
| 32 | DHT over IPv6 | Deferred | |
| 42 | DHT security extension | Deferred | |
| 48 | Tracker scrape | Deferred | |
| 52 | BitTorrent v2 | Deferred. Needs `sha2`. v2 only torrents are rejected with a clear error. Hybrid torrents work as v1. | |
| 55 | Hole punching | Deferred | |

### 8.2 Order, and what changed from README.md

The short outline in README.md has seven steps: bencode, metainfo and magnets, trackers, peer wire, piece manager, DHT and metadata, then daemon with CLI and MCP. This plan keeps that spine and makes five changes:

1. **Storage and verification come before the first download.** A download is not done until verified pieces are on disk. Storage is also fully testable offline, so it is cheap to land first.
2. **Daemon, CLI and MCP move up, right after the first download.** "AI first" is a headline goal. Every later feature then lands with its command, query and MCP tool in the same milestone, and can be tried by hand.
3. **Seeding comes before MSE.** MSE has two roles, initiator and receiver. The receiver needs the inbound listener that seeding brings. Seeding also gives real two instance swarm tests, which every later milestone uses.
4. **Magnet parsing moves next to metadata exchange.** A parsed magnet link is useless until BEP 9 and 10 exist.
5. **Trackers split in two.** HTTP first, because it is enough for a first download. UDP later.

Each milestone ends with `cargo test` green, `cargo build` and `cargo clippy` clean, and one commit.

### Milestone 0: Foundations

- **Scope.** `#![forbid(unsafe_code)]` in all three crates. Workspace lints (clippy, deny warnings). `crates/core/src/limits.rs`. The layering test from 3.1. A test helper module: seeded xorshift generator, and a builder that makes a small torrent (single file and multi file) from bytes in memory. A `tests/fixtures/` directory with two or three real .torrent files of freely licensed content (a Debian netinst ISO, an Ubuntu ISO, one multi file torrent). The owner answers open question 1 before milestone 3.
- **Going public (moved here from milestone 15, owner decision).** The repo is public from the start, so CI runs on three operating systems from the first commit. Details are in section 9.1.

| Task | Status |
| --- | --- |
| License decided as `MIT OR Apache-2.0`, `LICENSE-MIT` and `LICENSE-APACHE` added, workspace license and repository fields set | Done |
| `.horadric/` added to `.gitignore` | Done |
| README.md points at PLAN.md and has a License section | Done |
| Check the tree for secrets and personal paths, commit `Cargo.lock`, first commit | Done |
| Rename `master` to `main` | Done |
| Create the public repo `Mopra/waypoint` and push `main` | Done |
| CI with GitHub Actions on Windows, Linux and macOS | Done (build, test, clippy, fmt, audit). `cargo deny` and the weekly audit run remain |

- **BEPs.** None.
- **Tests.** Layering test passes on the empty modules. Fixture files load as bytes.
- **Done when.** The three crates forbid `unsafe`, lints are on, fixtures are in place, the first commit exists, `github.com/Mopra/waypoint` is public on `main`, and CI is green on three operating systems.

### Milestone 1: Bencode

- **Scope.** `decode` and `encode` in `crates/bencode` (the existing signatures stay). Add `decode_prefix(input) -> (Value, bytes_used)` for messages with a binary tail (needed by BEP 9). Add a raw span lookup, for example `raw_dict_value(input, key) -> Option<&[u8]>`, so the info hash is computed over the original bytes and never over a re-encoding. Strict integers (no leading zeros, no `-0`, `i64` overflow is an error). Duplicate keys are an error. Unsorted keys are accepted on decode, and `encode` always writes sorted keys. Depth limit 64, with a new error variant.
- **BEPs.** 3 (bencoding section).
- **Tests.** Every example in BEP 3. Each error variant with its byte offset. Round trip on all fixtures (decode, encode, compare bytes). Randomised: random bytes never panic, `decode(encode(v)) == v` for random values. Deep nesting returns an error and does not overflow the stack.
- **Done when.** All fixtures round trip byte for byte and the crate still has zero dependencies.

### Milestone 2: Metainfo

- **Scope.** `metainfo.rs`: parse a .torrent into a `Metainfo` type. Fields: `announce`, `announce-list` (tiers), `info.name`, `piece length`, `pieces` (split into 20 byte hashes), `length` or `files`, `private`. Info hash is SHA-1 over the raw `info` span. Validation: piece count matches total length, piece length is non zero, paths are non empty. Detect v2 only torrents and return a clear "not supported" error. Add `sha1` to `waypoint-core`.
- **BEPs.** 3, 12 (parse), 27 (flag).
- **Tests.** Each fixture's info hash equals the hash published by the distributor or shown by a reference client. Single file and multi file layouts. Missing fields, wrong types, `pieces` length not a multiple of 20, totals that do not match. Randomised: random bytes never panic.
- **Done when.** `wp inspect <file>` prints name, info hash, size, piece count, files and trackers for every fixture. (`inspect` is pure and needs no daemon, so it can land now.)

### Milestone 3: HTTP tracker

- **Scope.** Pure, in `tracker/mod.rs`: build the announce URL (percent encoded `info_hash` and `peer_id`, `port`, `uploaded`, `downloaded`, `left`, `event`, `compact=1`, `numwant`, `key`), parse the response (`interval`, `min interval`, compact `peers`, `peers6`, the older dictionary peer list, `failure reason`, `warning message`), tier ordering with HTTPS first. Peer id as `-WP0001-` plus 12 random bytes. Edge: `net/dial.rs` (one function for outbound TCP, with timeouts), `net/http.rs` (HTTP/1.1 GET, `Connection: close`, `Accept-Encoding: identity`, `Content-Length` and chunked bodies, at most 3 redirects, never from HTTPS to HTTP, body cap), `tracker/client.rs`. Add tokio, `getrandom` and the rustls stack to `waypoint-core`.
- **BEPs.** 3, 7, 12, 20, 23.
- **Tests.** URL building against hand checked strings, including bytes that need escaping. Response parsing against captured real responses and the BEP 23 layout. Failure responses. An in test HTTP server on loopback for the client: normal, chunked, redirect, oversized body, slow server (timeout). One network test, marked `#[ignore]` and run on demand, announces to a real tracker for a fixture torrent.
- **Done when.** The on demand network test returns a non empty peer list for a fixture torrent, and the same over HTTPS.

### Milestone 4: Storage and verification

- **Scope.** Pure, in `storage/mod.rs`: map a piece index and offset to file spans, `sanitise_path` with every rule from 4.5, resume data encode and decode (bencode). Pure, in `pieces.rs`: `Bitfield`, piece and block sizes including the short last piece. Edge, in `storage/disk.rs`: create directories and files under the download root, `set_len`, positional read and write, the "still inside the root" check, a verify function that hashes every piece with bounded `spawn_blocking` jobs and returns a bitfield.
- **BEPs.** 3.
- **Tests.** Span mapping across file boundaries, zero length files, single file and multi file. A table of hostile paths (`../x`, `C:\x`, `/etc/passwd`, `CON`, `a:b`, `x.` and more), each rejected or made safe, on every OS. Write then read back through temp directories. Verify: a torrent built by the test helper is complete when the data is intact, and marks exactly the damaged pieces when one byte is flipped. A symlink that points out of the root is refused (Unix test).
- **Done when.** Verifying intact data against a helper built torrent returns a full bitfield, and no hostile path writes outside the root.

### Milestone 5: Peer wire and first download

- **Scope.** Pure, in `peer/mod.rs`: the 68 byte handshake, and a codec for `keep-alive`, `choke`, `unchoke`, `interested`, `not interested`, `have`, `bitfield`, `request`, `piece`, `cancel`, with length caps from `limits.rs`. An incremental decoder that takes a byte buffer and yields whole messages. Pure, in `pieces.rs`: availability counts, rarest first picker, block bookkeeping, request timeout and reassignment. Edge, in `peer/conn.rs`: one task per peer over any `AsyncRead + AsyncWrite` stream (so MSE can wrap it later), handshake, info hash check, pipelined requests (depth 16), keep-alive, idle timeout. Edge, in `engine/torrent.rs`: announce, connect to peers up to the cap, assemble pieces in memory, hash off thread, write verified pieces, send `have`, ban peers after 3 bad pieces. A small seeder in the test helpers that serves a helper built torrent from memory. An example program, `fetch`, that downloads one .torrent to a directory and exits.
- **BEPs.** 3.
- **Tests.** Codec round trip for every message. Truncated and oversized frames. Wrong info hash in the handshake. Randomised: the decoder never panics, and any split of a valid byte stream yields the same messages. Picker: rarest piece chosen, partial pieces finished first, short last piece. Loopback: `fetch` downloads a multi file torrent from the test seeder and the data matches. A test seeder that sends a corrupt piece is banned and the download still completes from a second seeder.
- **Done when.** `cargo run -p waypoint-core --example fetch` downloads a real Linux ISO from the public swarm and the result passes a full verify.

### Milestone 6: Engine, commands and queries, daemon and CLI

- **Scope.** `app/model.rs`, `app/commands.rs`, `app/queries.rs` as in 3.3. `engine/mod.rs`: the session task that owns many torrents, the bounded command channel, the published snapshot. `engine/resume.rs`: save and load resume data, the torrent copy and the config, with atomic writes. `crates/cli`: `ipc.rs` (length prefixed JSON frames, token and version in the first frame, Unix socket and named pipe), `daemon.rs`, `config.rs`, `render.rs`, and every subcommand from section 7 except `mcp`. Download root confinement in `app`. Auto start. Graceful shutdown. Add `serde` and `serde_json`.
- **BEPs.** None new.
- **Tests.** `app` tests with a real engine and the test seeder: add, list, pause, resume, remove, remove with data. Commands return no snapshots (checked by their types). A subdirectory of `..` or an absolute path is rejected. IPC: round trip, wrong token, wrong version, oversized frame, two clients at once. Restart: stop the daemon mid download, start it, the torrent continues and no verified piece is hashed again. Unclean stop: only missing pieces are hashed. CLI: the existing `cli_definition_is_valid` test covers the grown definition, plus text and JSON rendering tests.
- **Done when.** In a terminal: `wp add <file>`, `wp list`, `wp status`, `wp pause`, `wp resume`, `wp stop`, then `wp list` again shows the torrent with its progress kept.

### Milestone 7: MCP server

- **Scope.** `crates/cli/src/mcp.rs` with `rmcp` over stdio. The 14 tools from section 6, each a direct mapping to one `Command` or `Query`. Request origin (CLI or MCP) carried in the IPC frame. The delete gate and the read only flag. Tool annotations. Cleaning of untrusted text in `app::queries`, so the CLI benefits too. Add `rmcp` (and `schemars` if this rmcp version needs it).
- **BEPs.** None.
- **Tests.** An in process MCP client lists the tools and gets exactly the expected names and schemas. One call per tool against a daemon with the test seeder. `remove_torrent` with `delete_data` is refused by default and allowed with the config flag. `--read-only` exposes 8 tools. A torrent whose name holds control characters and a very long string comes back cleaned. A test asserts that the set of MCP tools and the set of CLI subcommands cover the same `Command` and `Query` variants, apart from the listed exceptions (`SetConfig`, `Shutdown`).
- **Done when.** An AI client configured with `wp mcp` adds a legal torrent, reports its progress and pauses it, with no CLI use.

### Milestone 8: Seeding, inbound connections and choking

- **Scope.** `engine/listener.rs`: accept inbound TCP on `listen_port`, match the handshake's info hash to a torrent. Serve `request` messages from disk, honour `cancel`. `peer/choke.rs`: the choking algorithm with optimistic unchoke. Interest tracking. `net/rate.rs` and the `SetLimits` command wired through. Seed after completion, with a configurable stop ratio. Announce `completed` and `stopped`. Replace the test seeder with real waypoint to waypoint tests where that is simpler.
- **BEPs.** 3.
- **Tests.** Choker: table driven cases for leeching and seeding, optimistic slot rotation, with time passed in. Two engines on loopback: A seeds, B downloads, data matches. Three engines: a new peer gets data through the optimistic slot. A request for a piece the seeder lacks, or over 16 KiB, drops the peer. Rate limit: a capped transfer stays within 10 percent of the cap.
- **Done when.** One waypoint instance downloads a torrent fully from another over loopback, and a reference client (qBittorrent or Transmission) downloads from waypoint.

### Milestone 9: MSE encryption

- **Scope.** Pure, in `peer/mse.rs`: RC4, a fixed width 768-bit unsigned integer with modular exponentiation, the MSE handshake as a state machine for both roles (bytes in, bytes out, random bytes passed in), key derivation, pad handling, the resynchronisation scan for the verification constant, `crypto_provide` and `crypto_select`. Edge: wrap the peer stream in an RC4 reader and writer. Inbound: tell a plaintext handshake from MSE by the first bytes, find the torrent by the obfuscated info hash. The `encryption` setting with `require` as the default. Count handshake outcomes by cause and show them in `wp status`. Optional: send `supportcrypto=1` or `requirecrypto=1` to trackers.
- **BEPs.** None (MSE/PE is a de facto standard, specified outside the BEP series).
- **Tests.** RC4 against the RFC 6229 vectors. Modular exponentiation against values computed once with an independent tool and committed, plus identities (`g^(a*b)` equals both sides of a DH exchange). Initiator against receiver in memory, with every pad length from 0 to 512 at both ends sampled. Truncated and garbage handshakes fail cleanly and within the byte limits. Randomised: the state machine never panics. Two engines on loopback with `require` transfer a torrent. With `require`, a plaintext inbound handshake is dropped. Manual interoperability check, written down: download from and upload to qBittorrent and Transmission with their encryption set to forced.
- **Done when.** A real swarm download completes with `encryption = require`, and `wp peers` shows every connection as encrypted.

### Milestone 10: UDP tracker

- **Scope.** Pure, in `tracker/mod.rs`: `connect`, `announce` and `error` packets, connection id lifetime (one minute), retry schedule (15 seconds times 2 to the power n). Edge, in `tracker/client.rs`: one shared UDP socket, transaction id matching, timeouts. Skipped in strict mode and when a proxy is set. If TLS was not ready in milestone 3, HTTPS trackers land here.
- **BEPs.** 15.
- **Tests.** Packets byte for byte against the BEP 15 layouts. Wrong transaction id and short packets are ignored. An in test UDP tracker on loopback: normal, lost first packet (retry), expired connection id, error reply. One on demand network test against a real UDP tracker. Strict mode: a torrent with only UDP trackers reports "skipped by strict mode".
- **Done when.** A torrent that lists only UDP trackers downloads in standard mode.

### Milestone 11: Extension protocol, magnet links, metadata exchange and PEX

- **Scope.** Pure, in `peer/ext.rs`: the extension handshake (reserved bit, `m` dictionary, `metadata_size`, `v`), `ut_metadata` (request, data, reject, 16 KiB pieces, assembled metadata must hash to the info hash before it is parsed), `ut_pex` (added, dropped, flags, at most one message per minute, size caps). Pure, in `magnet.rs`: `xt=urn:btih:` in hex and base32, `dn`, `tr`, `x.pe`, percent decoding. Engine: a torrent can start in a "fetching metadata" state. Private torrents never use PEX. `add` accepts magnet links in the CLI and MCP.
- **BEPs.** 9, 10, 11, 27.
- **Tests.** The examples in BEP 9 and BEP 10. Magnet links in hex and base32, with and without trackers, malformed ones. `metadata_size` over the cap is refused. Metadata that does not match the info hash is discarded and the peer is dropped. Two engines on loopback: B adds a magnet link with A's address as `x.pe`, fetches metadata, then downloads. Three engines: C learns of A through PEX from B. A private torrent sends and accepts no PEX.
- **Done when.** `wp add "<magnet with a tracker>"` for a legal torrent fetches metadata and completes the download.

### Milestone 12: DHT

- **Scope.** Pure, in `dht/mod.rs`: KRPC encode and decode (`ping`, `find_node`, `get_peers`, `announce_peer`, errors), compact node info, XOR distance, the routing table (160 buckets, 8 nodes each, good, questionable and bad nodes, bucket refresh), token creation and checking (secret rotated every 5 minutes, previous secret accepted), the iterative lookup as a state machine. Edge, in `dht/node.rs`: one UDP socket task, transaction matching, timeouts, inbound query rate limit, bootstrap from configurable routers, routing table saved to `dht.dat`. Engine: `get_peers` and `announce_peer` per torrent, the `port` peer message, the DHT reserved bit. Off for private torrents, in strict mode and when a proxy is set.
- **BEPs.** 5, 27.
- **Tests.** Every example packet in BEP 5, byte for byte in both directions. Routing table: insertion, full buckets, eviction of bad nodes, closest node search, with time passed in. Tokens: valid, expired, wrong IP. Lookup state machine driven by scripted replies. Randomised: datagrams never panic. Twenty nodes in one process on loopback: a peer announced at one node is found from another. One on demand network test: bootstrap and find peers for a fixture torrent's info hash.
- **Done when.** `wp add "<magnet with no trackers>"` for a legal, well seeded torrent finds peers, fetches metadata and completes.

### Milestone 13: Performance pass

- **Scope.** Build `swarm_bench`. Measure every target in 5.2 before changing anything. Then, in order of measured gain: endgame mode, adaptive pipeline depth, buffer pool, vectored socket writes, batched `have`, file handle cache, parallel recheck, lock and channel review under a profiler. Nothing is optimised without a number that shows the need.
- **BEPs.** None.
- **Tests.** Endgame: the last blocks are requested from several peers and duplicates are cancelled (pure picker tests plus a loopback test with one slow seeder). Memory cap: a fast seeder and a throttled disk keep partial piece memory under the cap. The small loopback benchmark as an on demand regression test.
- **Done when.** Each target in 5.2 is met, or changed with a written reason and the measured number beside it.

### Milestone 14: Hardening pass

- **Scope.** `cargo fuzz` targets for bencode, metainfo, peer codec, MSE handshake, extension messages, KRPC, tracker responses and IPC frames, each run for at least one hour, with every finding fixed and turned into a regression test. Review every cap in `limits.rs` against its use. Review strict mode end to end with a packet capture: no plaintext BitTorrent bytes leave the machine. `bind_address` (and `bind_device` on Linux) through `net/dial.rs`, with the no fallback rule. `deny.toml` and `cargo audit` set up locally. A 24 hour soak run with several torrents: no growth in memory, no stuck tasks. Draft the threat model for SECURITY.md from section 4. Optional, only if the owner wants it for 1.0: the SOCKS5 proxy.
- **BEPs.** None.
- **Tests.** Regression tests from fuzz findings. Bind to an address that does not exist: nothing connects and the status says why. Strict mode: tracker and DHT tasks are never started (asserted in an engine test). If SOCKS5 is built: an in test SOCKS5 server, a transfer through it, and proof that no UDP socket is opened.
- **Done when.** Fuzz targets run clean for an hour each, the soak run is flat, and the packet capture in strict mode shows only TLS and MSE traffic.

### Milestone 15: Open source release

See section 9.2. The repo itself is already public by then (milestone 0, section 9.1).

- **Done when.** README.md, CONTRIBUTING.md and SECURITY.md are in place, and a tagged release has downloadable binaries with checksums.

## 9. Open source release

The owner decided to publish the repo now instead of at the last milestone. The work is split in two: what happens in milestone 0, and what stays in milestone 15.

### 9.1 Going public, in milestone 0

1. **License. Done.** Dual licensed, `MIT OR Apache-2.0`, the Rust norm. Apache-2.0 adds a patent grant, MIT keeps it simple for everyone else. `LICENSE-MIT` and `LICENSE-APACHE` are in the repo root, and the workspace license field is set. README.md has a License section with the standard contribution clause.
2. **Housekeeping. Done.** `.horadric/` is in `.gitignore` (done). Commit `Cargo.lock`, because `wp` is a binary. Check the tree for secrets and personal paths before the first push.
3. **Branch rename. Done.** The local branch is `master` and the main branch is `main`. Rename before the first push: `git branch -m master main`.
4. **Create the repo. Repo created and pushed. Still to do: branch protection, private vulnerability reporting, Dependabot alerts, topics.** Public repo `waypoint` under the "Mopra" account, then push `main`. Turn on branch protection for `main` (CI must pass), private vulnerability reporting and Dependabot alerts. Add topics such as `bittorrent`, `rust`, `mcp`, `cli`.
5. **CI with GitHub Actions. Running and green. Still to do: `cargo deny check` and the weekly scheduled audit.** On `windows-latest`, `ubuntu-latest` and `macos-latest`: `cargo build`, `cargo test`, `cargo clippy` with warnings denied, `cargo fmt` check. One Linux job for `cargo audit` and `cargo deny check`. A weekly scheduled audit run.

### 9.2 Release, in milestone 15

1. **README.md.** Rewrite for users: what it is, install, quick start with the CLI, MCP setup snippet, the settings, and an honest security section taken from section 4 (what MSE is and is not, what peers and trackers see). No "completely encrypted" claim without the qualifier.
2. **CONTRIBUTING.md.** The rules from CLAUDE.md in plain form: hand written protocol, the allowed crate list and how to propose a new one, pure code inside and IO at the edge, tests with every change, no `unsafe`, no em dashes.
3. **SECURITY.md.** Threat model, what is in and out of scope, how to report a vulnerability privately (GitHub private advisories), supported versions.
4. **Release binaries.** A workflow triggered by a `v*` tag builds `wp` in release mode for Windows x86_64, Linux x86_64, macOS arm64 and macOS x86_64, and attaches the archives and a SHA-256 checksum file to a GitHub release.
5. **First release.** Tag `v0.1.0` once CI is green.

**Legal note.** waypoint is a content neutral tool, like a web browser or an FTP client. It does not find, index or recommend content. The README will say so, and will say that users are responsible for what they share. All development, tests, benchmarks and examples in this repo use only legal torrents: Linux distribution images and data generated by the test helpers. Real .torrent fixtures are limited to freely licensed content.

## 10. Open questions for the owner

Already answered and removed from this list: the extra crates (approved as listed in 4.6), the license (`MIT OR Apache-2.0`), when to go public (now, in milestone 0), the README.md pointer to PLAN.md (added), and `.horadric/` (ignored).

1. **New core modules.** CLAUDE.md lists seven modules in `crates/core`. This plan adds `app`, `engine`, `net` and `limits`, puts MSE and metadata exchange inside `peer`, and turns four modules into directories. Is that acceptable, and should CLAUDE.md be updated to match?
2. **Encryption wording and default.** Do you accept `encryption = require` as the default, knowing it loses peers that have encryption off? And do you accept the honest wording in 4.1 in place of "completely encrypted"?
3. **Strict mode.** Is `privacy = "standard"` the right default, with strict as an opt in? Strict by default would break most magnet links.
4. **Daemon auto start.** Should `wp add` and `wp mcp` start the daemon on their own (recommended), or should the user always run `wp daemon` first?
5. **crates.io.** GitHub release binaries only, or also publish to crates.io? The names `bencode` and `waypoint` are probably taken there, so publishing would mean renaming the packages.
6. **Seeding default.** Seed forever, or stop at a ratio (for example 2.0) by default?
7. **File selection.** Is "download every file in the torrent" acceptable for 1.0, with per file selection deferred?
8. **uTP and IPv6 DHT.** Both are deferred. uTP costs some peers. Is that acceptable for 1.0?
9. **SOCKS5.** In 1.0 (milestone 14) or after?
