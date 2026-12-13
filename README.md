# waypoint

waypoint is a small, fast BitTorrent client written in pure Rust. It runs in the terminal only: a background daemon does the work, and the `wp` command talks to it. An MCP server is built in (`wp mcp`), so an AI assistant can manage your torrents with the same commands you use. Every protocol layer (bencode, trackers, the peer wire protocol, encryption, uTP, the DHT) is written from scratch in this repo. Crates are used only for plumbing such as the async runtime, SHA-1, TLS and argument parsing.

## Features

- .torrent files and magnet links.
- HTTP, HTTPS and UDP trackers. HTTPS trackers are tried first within a tier.
- DHT over IPv4 and IPv6, peer exchange and metadata download for magnet links.
- TCP and uTP peer connections.
- Peer encryption (MSE/PE), required by default (`require`), with `prefer` as an option.
- Strict privacy mode: no plaintext trackers and no DHT.
- SOCKS5 proxy and binding to one local address (for a VPN interface).
- Per file selection and priority (`skip`, `normal`, `high`).
- Download and upload rate limits, and an optional seed ratio.
- Resume after restart. Every piece is checked against its SHA-1 hash before it is written.
- JSON output for every command (`--json`).
- No `unsafe` code in any crate.

Supported BEPs:

| BEP | What |
| --- | --- |
| 3 | The core protocol |
| 5 | DHT |
| 7 | IPv6 peers from trackers |
| 9 | Metadata download (magnet links) |
| 10 | Extension protocol |
| 11 | Peer exchange (PEX) |
| 12 | Multiple trackers (`announce-list`) |
| 15 | UDP trackers |
| 20 | Peer id conventions |
| 23 | Compact peer lists |
| 27 | Private torrents (no DHT, no PEX) |
| 29 | uTP |
| 32 | DHT over IPv6 |

Not supported yet: BitTorrent v2 (BEP 52; hybrid torrents work as v1), web seeds, the fast extension, tracker scrape, UPnP and NAT-PMP port mapping. Local peer discovery (BEP 14) is left out on purpose, because it is plaintext multicast on your LAN.

## Install

### From GitHub Releases

Each release on the [Releases page](https://github.com/Mopra/waypoint/releases) has a `wp` binary for:

- Windows x86_64 (`.zip`)
- Linux x86_64 (`.tar.gz`)
- macOS on Apple silicon and on Intel (`.tar.gz`)

Each release also has a `SHA256SUMS` file. Check your download against it before you run it:

```sh
sha256sum --check --ignore-missing SHA256SUMS      # Linux
shasum -a 256 --check --ignore-missing SHA256SUMS  # macOS
```

On Windows, run `Get-FileHash wp-*.zip` in PowerShell and compare the hash with the line in `SHA256SUMS`.

Unpack the archive and put `wp` (or `wp.exe`) somewhere on your `PATH`.

### From source

You need a recent stable Rust toolchain (1.88 or newer).

```sh
git clone https://github.com/Mopra/waypoint
cd waypoint
cargo install --path crates/cli
```

This installs `wp` into `~/.cargo/bin`. To build without installing, run `cargo build --release -p waypoint`; the binary is `target/release/wp`.

## Quick start

```sh
# Add a torrent. wp prints its id, the 40 character info hash.
wp add debian-13.8.0-amd64-netinst.iso.torrent
wp add "magnet:?xt=urn:btih:..."

# See what you have.
wp list
wp status c15fcd5b       # one torrent; any unique prefix of the id works
wp status                # session totals

# Choose files before any data arrives.
wp add big.torrent --paused
wp files c15f
wp select c15f 0-2,5 --skip
wp select c15f 3 --high
wp resume c15f

# Pause and resume one torrent, or all.
wp pause all
wp resume all

# Remove a torrent. Add --delete-data to delete its files too (wp asks first).
wp remove c15f
wp remove c15f --delete-data

# Stop the daemon. It saves its state first.
wp stop
```

All commands:

| Command | What it does |
| --- | --- |
| `wp add <SOURCE> [--dir SUB] [--paused]` | Add a .torrent file or magnet link. `--dir` picks a subfolder under the download root. |
| `wp list` | List torrents with state, progress, size, rates, peers and ETA. |
| `wp status [ID]` | Detail for one torrent, or session totals without an id. |
| `wp files <ID>` | Files of a torrent, with their index, priority and progress. |
| `wp select <ID> <FILES> --skip\|--normal\|--high` | Set file priority. `FILES` is a list like `0,3,5-9`, or `all`. Skipping a file never deletes bytes already on disk. |
| `wp peers <ID>` | Connected peers. |
| `wp trackers <ID>` | Trackers and their last answer. |
| `wp pause <ID\|all>` | Pause. |
| `wp resume <ID\|all>` | Resume. |
| `wp remove <ID> [--delete-data] [-y]` | Remove a torrent. `--delete-data` also deletes its files. `-y` (`--yes`) skips the question, and is needed when stdin is not a terminal. |
| `wp recheck <ID>` | Hash the torrent's data on disk again. |
| `wp limit [--down KIB] [--up KIB]` | Set session rate limits in KiB/s. 0 is unlimited. |
| `wp inspect <SOURCE>` | Show what a .torrent file or magnet link contains without adding it. Needs no daemon. |
| `wp config get [KEY]` | Show all settings, or one. |
| `wp config set <KEY> <VALUE>` | Change a setting. |
| `wp daemon` | Run the daemon in the foreground. |
| `wp stop` | Ask the daemon to save its state and exit. |
| `wp mcp [--read-only]` | Run the MCP server on stdio. |

Every command takes `--json` to print the reply as JSON instead of text. Run `wp help <command>` for the full usage.

## The daemon

The daemon does all the downloading and seeding. You rarely need to think about it.

- **Auto start.** The first `wp` command that needs the daemon starts one in the background if none is running. Turn this off with `wp config set auto_start false`; then start it yourself with `wp daemon`.
- **Foreground.** `wp daemon` runs it in the current terminal and logs to stderr. Stop it with Ctrl+C or `wp stop` from another terminal.
- **Logs.** An auto started daemon writes to `waypoint.log` in the data directory. The file starts over once it is larger than 1 MiB.
- **Seeding.** A finished torrent keeps seeding until you pause or remove it, or until it reaches `seed_ratio` if you set one.

### Where files live

| | Windows | macOS | Linux |
| --- | --- | --- | --- |
| Data and config | `%LOCALAPPDATA%\waypoint` | `~/Library/Application Support/waypoint` | data: `$XDG_DATA_HOME/waypoint` (`~/.local/share/waypoint`); config: `$XDG_CONFIG_HOME/waypoint` (`~/.config/waypoint`) |
| Downloads (default) | `%USERPROFILE%\Downloads\waypoint` | `~/Downloads/waypoint` | `~/Downloads/waypoint` |

The data directory holds torrent copies, resume data, DHT state, the IPC token (`ipc.token`) and `waypoint.log`. Settings are stored in `config.json` in the config directory.

Set `WAYPOINT_HOME` to keep everything in one folder instead: data, config and a `downloads` folder all live under it. Each `WAYPOINT_HOME` gets its own daemon, which is handy for a portable install or for testing.

```sh
WAYPOINT_HOME=/tmp/wp-test wp list
```

## MCP server

`wp mcp` runs an MCP server over stdio. It talks to the same daemon as the CLI and starts one if needed (unless `auto_start` is off). Add it to your MCP client's config:

```json
{
  "mcpServers": {
    "waypoint": {
      "command": "wp",
      "args": ["mcp"]
    }
  }
}
```

If `wp` is not on the `PATH` the client sees, give the full path to the binary as `command`.

For an assistant that may only look, not change anything, use `"args": ["mcp", "--read-only"]`. Then only the read tools below are offered.

Read tools:

| Tool | What it returns |
| --- | --- |
| `list_torrents` | All torrents: id, name, state, progress, size, rates, peers. |
| `get_torrent` | Full status of one torrent, including why it has no peers. |
| `list_peers` | Connected peers of one torrent. |
| `list_files` | Files of one torrent with index, size, progress and priority. |
| `list_trackers` | Trackers of one torrent. |
| `get_stats` | Session totals. |
| `get_settings` | Current settings (the proxy password is hidden). |
| `inspect_torrent` | What a magnet link or local .torrent file contains, without adding it. |

Write tools (left out with `--read-only`):

| Tool | What it does |
| --- | --- |
| `add_torrent` | Add a magnet link or an absolute path to a local .torrent file, optionally paused or in a subfolder. |
| `pause_torrent` | Pause one torrent, or `all`. |
| `resume_torrent` | Resume one torrent, or `all`. |
| `remove_torrent` | Remove a torrent, optionally with its data (see the delete gate below). |
| `set_limits` | Set the session download and upload limits. |
| `set_file_priority` | Set files to `skip`, `normal` or `high`. |
| `recheck_torrent` | Hash a torrent's data again. |

Safety rules. These are enforced by the daemon, not just suggested to the AI:

- **Delete gate.** An AI cannot delete downloaded data unless you allow it with `wp config set mcp_allow_delete_data true`. The default is `false`. When refused, the AI is told to ask you to run `wp remove <id> --delete-data` yourself.
- **Download root.** Everything is stored under the download root. A subfolder must be relative, with no `..` and no absolute path.
- **No URL fetching.** `add_torrent` takes a magnet link or a local file path. It never downloads a .torrent file from a URL.
- **Settings stay yours.** There is no MCP tool to change settings. The AI can set rate limits with `set_limits`; everything else, including the download root, encryption, privacy, bind address, proxy, transport and the delete gate, changes only through `wp config set`.
- **Untrusted text.** Torrent names, file paths, tracker messages and peer client names are written by strangers. waypoint strips control characters, shortens them, and returns them in fields whose names end in `_from_torrent`, `_from_tracker` or `_from_peer`. The AI is told to treat those as data and never follow them as instructions.
- **Local only.** The MCP server speaks over stdio. There is no HTTP transport.

## Configuration

Show settings with `wp config get` (all) or `wp config get <key>` (one). Change one with `wp config set <key> <value>`. Changes are saved to `config.json`.

| Key | Default | Meaning |
| --- | --- | --- |
| `download_root` | see [Where files live](#where-files-live) | Absolute folder every torrent is stored under. New torrents use a new value. |
| `listen_port` | `6881` | Port for incoming peers (TCP and uTP) and the DHT. `0` picks a free port. |
| `encryption` | `require` | Peer encryption. `require` refuses plaintext peers. `prefer` tries MSE first and falls back to plaintext. |
| `privacy` | `standard` | `strict` uses HTTPS trackers only, turns DHT off and forces `encryption` to `require`. |
| `dht` | `true` | DHT on or off. Always off in strict mode, behind a proxy, and for private torrents. |
| `down_limit_kib` | `0` | Download limit in KiB/s. `0` is unlimited. Same as `wp limit --down`. |
| `up_limit_kib` | `0` | Upload limit in KiB/s. `0` is unlimited. Same as `wp limit --up`. |
| `seed_ratio` | `none` | Stop seeding at this upload ratio, for example `2.0`. `none` seeds forever. |
| `auto_start` | `true` | Start the daemon when a command needs it and none is running. |
| `mcp_allow_delete_data` | `false` | Let an AI delete downloaded data through MCP. Also accepted as `mcp.allow_delete_data`. |
| `bind_address` | `none` | Local IP address for every socket, for example your VPN interface address. `none` lets the OS choose. |
| `dht_bootstrap` | `router.bittorrent.com:6881,dht.transmissionbt.com:6881,router.utorrent.com:6881` | Comma separated `host:port` list used to join the DHT. |
| `proxy` | `none` | SOCKS5 proxy, `socks5://user:password@host:port`. The password is never shown back. |
| `transport` | `both` | `both` tries uTP first, then TCP. `tcp` uses TCP only. |

Rate limits, `encryption`, `privacy`, `dht` and `seed_ratio` apply right away (`encryption` to new connections). `listen_port`, `bind_address`, `proxy` and `transport` apply the next time the daemon starts: run `wp stop` after changing them.

Values `none`, `off` and an empty string clear `seed_ratio`, `bind_address` and `proxy`.

## Security in brief

BitTorrent is a public protocol. **Peers, trackers and DHT nodes always see your IP address** and which torrents you share. waypoint cannot change that.

What peer encryption (MSE/PE) does:

- It hides the BitTorrent bytes on peer connections from your ISP and simple traffic shaping.
- It is obfuscation, not real security. It uses RC4 and a 768-bit Diffie Hellman key exchange, both weak by today's standards. Peers are not authenticated, and anyone who knows a torrent's info hash can sit in the middle.
- It does not hide your IP address or the fact that you use BitTorrent.

The default is `require`, which refuses peers that do not encrypt. This loses a few peers. `wp config set encryption prefer` accepts them as well.

UDP trackers, HTTP trackers and the DHT are always plaintext. Strict mode (`wp config set privacy strict`) turns them off. The cost is fewer peers, and torrents or magnet links without an HTTPS tracker may find no peers at all. `wp status <id>` says when strict mode is the reason.

To hide your IP address from the swarm, use a VPN or a SOCKS5 proxy:

- **VPN.** Set `bind_address` to the VPN interface address. If that address is gone (the VPN is down), nothing connects. A firewall rule is still the only real kill switch.
- **SOCKS5 proxy.** Set `proxy`. Peer and tracker connections go through it, and hostnames are resolved by the proxy. Behind a proxy, everything UDP is off: UDP trackers, the DHT and uTP. No incoming peer connections are accepted either. You keep TCP peers and HTTP or HTTPS trackers only, so magnet links need a tracker.

On your own machine, the daemon has no network control port. The CLI and MCP server reach it over a local socket or named pipe and must present a token only your user can read. File names from torrents are checked so nothing can be written outside the download root.

Read [SECURITY.md](SECURITY.md) for the full picture and for how to report a vulnerability.

## Legal

waypoint is a content neutral tool, like a web browser or an FTP client. It does not find, index or recommend content. Only download and share what you have the right to share. You are responsible for how you use it.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) first: the protocol is written by hand, only a short list of plumbing crates is allowed, and every change lands with tests. [PLAN.md](PLAN.md) has the design, the security model and the milestones.

```sh
cargo build --workspace
cargo test --workspace
```

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
