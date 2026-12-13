# Security policy

This page says what waypoint protects, what it does not, and how to report a vulnerability. It tries hard not to overpromise.

## Reporting a vulnerability

Please report security problems privately. Do not open a public issue.

1. Go to the repository on GitHub and open the **Security** tab.
2. Click **Report a vulnerability**. This uses GitHub private vulnerability reporting, so only the maintainers see it.
3. Describe the problem, the version or commit, your platform, and how to reproduce it. A small .torrent file, packet capture or test case helps a lot.

We aim to reply within 7 days. We will tell you when a fix is ready and credit you in the advisory unless you prefer not to be named.

## Supported versions

Only the latest release gets security fixes. Please upgrade before reporting, and check that the problem is still there.

| Version | Supported |
| --- | --- |
| Latest release | Yes |
| Anything older | No |

## The short version

BitTorrent is a public protocol. Other people in a swarm always see your IP address and what you share. waypoint cannot change that.

What waypoint does promise:

- Peer connections are obfuscated with MSE by default.
- Trackers are contacted over HTTPS when the tracker offers it.
- The control channel never leaves your machine.
- A strict mode turns off every plaintext protocol.

To hide your IP address you need a VPN or a proxy. waypoint can work with one, but it does not provide one.

## Who can see what

This table assumes every waypoint protection is on.

| Who | What they can see |
| --- | --- |
| Peers in the swarm | Your IP address and port, which torrent you are in, and which pieces you have. Always. This is how BitTorrent works. |
| Trackers | Your IP address, port, the torrent's info hash, and how much you have uploaded and downloaded. Always. |
| DHT nodes | Your IP address and the info hashes you look up or announce. Always, while DHT is on. |
| Your ISP or a passive network observer | With MSE, no readable BitTorrent bytes on peer connections. They still see IP addresses, timing and volume. UDP tracker and DHT traffic is plaintext and names the info hash. |
| An active attacker on the network path | Can break MSE for any torrent whose info hash they know. For public torrents the info hash is public. |

## Peer encryption (MSE)

Message Stream Encryption, also called Protocol Encryption, is the encryption most BitTorrent clients support. It is not an official BEP.

How it works:

- The two peers agree on a key with Diffie Hellman over a fixed 768-bit prime.
- The stream is then encrypted with RC4.
- The info hash is never sent in the clear, and random padding hides the handshake length.

What it is worth:

- **MSE is obfuscation, not confidentiality.** It stops passive inspection and simple throttling. It is not modern cryptography.
- RC4 is a broken cipher.
- A 768-bit Diffie Hellman group is within reach of a well funded attacker.
- The peer is not authenticated, and the stream has no integrity check. Anyone who knows the info hash can sit in the middle.
- Our RC4 and Diffie Hellman code is not constant time. That is fine for an obfuscation layer and would not be fine for real cryptography.
- MSE does not hide your IP address or the fact that you are using BitTorrent.

The `encryption` setting:

| Value | Outbound | Inbound | Default |
| --- | --- | --- | --- |
| `require` | MSE with RC4 only. No plaintext fallback. | Plaintext handshakes are dropped. | Yes |
| `prefer` | Try MSE first, fall back to plaintext. | Both accepted. | No |

With `require`, you lose peers that have encryption turned off. Most current clients support MSE, so the loss is usually small.

Data integrity does not depend on encryption. Every piece is checked against its SHA-1 hash from the torrent before it counts as complete, and unverified data never reaches your files. SHA-1 has known collision attacks: a crafted torrent could contain two colliding pieces, but a peer cannot swap data in an honest torrent.

## Trackers and DHT

| Channel | Encrypted | Note |
| --- | --- | --- |
| HTTPS tracker | Yes, TLS | Preferred. The tracker's hostname is still visible through DNS and TLS SNI. |
| HTTP tracker | No | Info hash, port and counters travel in the clear. |
| UDP tracker | No | The protocol has no encrypted form. |
| DHT | No | Every lookup names the info hash to strangers. |
| PEX | Inside the peer connection | As protected as the peer connection itself. |

Within a tracker tier, HTTPS trackers are tried first. A redirect from HTTPS to HTTP is refused.

## Strict mode

Set `privacy = "strict"` to turn off everything that sends BitTorrent data in plaintext. The default is `"standard"`.

In strict mode:

- MSE is required and cannot be lowered.
- Only HTTPS trackers are used. HTTP and UDP trackers are skipped.
- DHT is off.
- PEX stays on, because it travels inside encrypted peer connections.

What it costs:

- A torrent whose trackers are all HTTP or UDP finds no peers at all.
- Magnet links without an HTTPS tracker usually do not work, because DHT is the normal way to find peers for them.
- You get fewer peers, so downloads are slower.

`wp status` tells you when strict mode is the reason a torrent has no peers.

Strict mode does not hide your IP address from peers or from HTTPS trackers.

## Local security

These protect you from other programs and users on the same machine, and from untrusted torrents.

- **No network control port.** The daemon listens on a Unix domain socket (Linux and macOS, in a directory only you can open) or a local named pipe that refuses remote clients (Windows). It never opens a TCP control port, and there is no setting to make it do so.
- **IPC token.** The daemon writes a random token to `ipc.token` in your data directory, readable only by you. Every client must send it first. A wrong token closes the connection.
- **MCP over stdio only.** `wp mcp` talks to the AI client over standard input and output. There is no HTTP or SSE transport.
- **Delete gate.** An AI agent cannot delete downloaded data unless you set `mcp.allow_delete_data = true`. The default is `false`. Otherwise the agent is told to ask you to run `wp remove <id> --delete-data` yourself. Security settings (download root, encryption, privacy mode, bind address, proxy) cannot be changed over MCP at all.
- **Download root.** Every torrent is stored under one configured folder. A command can pick a subfolder, never a path outside it.
- **Untrusted paths.** File names inside a torrent come from strangers. waypoint rejects or rewrites `..`, absolute paths, drive letters, reserved Windows names, control characters and similar tricks, and checks that a symlink cannot lead outside the download root.
- **Untrusted text.** Torrent names, file names, tracker messages and peer client names are stripped of control characters and shortened before they reach your terminal or an AI agent.
- **Parser limits.** Every length that comes from the network or a file is checked against a fixed cap before memory is allocated.
- **No unsafe code.** Every crate has `#![forbid(unsafe_code)]`.

## In scope

- Crashes, hangs or unbounded memory use caused by data from peers, trackers, DHT nodes, .torrent files or magnet links.
- Files written outside the download root.
- Anything that lets another local user or a remote host control the daemon.
- Plaintext BitTorrent traffic leaving the machine while strict mode is on.
- An AI agent getting past the delete gate or changing security settings over MCP.

## Out of scope

- The known weaknesses of MSE described above (RC4, 768-bit Diffie Hellman, no authentication, timing).
- Peers, trackers or DHT nodes seeing your IP address or the torrents you share.
- SHA-1 collisions in torrents crafted to contain them.
- Attacks that need an account on your machine with your own user rights.
