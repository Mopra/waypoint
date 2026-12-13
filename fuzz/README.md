# waypoint fuzz targets

Coverage guided fuzzing with [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) and libFuzzer (PLAN 4.5, milestone 17). This crate lives outside the cargo workspace (its `Cargo.toml` has its own empty `[workspace]` table), needs a nightly toolchain and never ships in `wp`.

## Targets

| Target | What it checks |
| --- | --- |
| `bencode_decode` | `bencode::decode` never panics; `decode_prefix` agrees; `decode(encode(v)) == v` and `encode` is stable. |
| `metainfo_parse` | `metainfo::parse` and `from_info_bytes` never panic; the info hash matches the info bytes, which parse on their own. |
| `magnet_parse` | `magnet::parse` and `percent_decode` never panic; `parse(to_uri(m)) == m`. |
| `peer_decoder` | `peer::Decoder` gives the same messages whether bytes arrive in one push or in arbitrary splits; every message round trips through `peer::encode`. |
| `peer_handshake` | `peer::Handshake::decode` never panics and round trips. |
| `peer_ext` | `ExtHandshake`, `MetadataMsg` and `Pex` decode never panic and round trip. |
| `mse_receiver` | `peer::mse::Receiver` fed arbitrary bytes in arbitrary splits never panics, never waits past `MAX_HANDSHAKE_BYTES`, and errors are final. |
| `mse_initiator` | The same for `peer::mse::Initiator` after `start`. |
| `tracker_http` | `tracker::parse_announce_response` and the compact peer parsers never panic; the peer count stays under its cap. |
| `tracker_udp` | `tracker::udp` connect and announce parsers (IPv4 and IPv6) never panic. |
| `dht_krpc` | `dht::decode` never panics and round trips; error replies for bad queries encode; saved state and compact nodes decode safely. |
| `resume_decode` | `storage::ResumeData::decode` never panics and round trips. |
| `sanitise_path` | `storage::sanitise_path` never panics, and an accepted path is relative with only normal components: no `..`, separators, NUL, Windows forbidden characters, trailing dots or spaces, or device names, and bounded lengths. |
| `utp_packet` | `utp::Packet::decode` never panics and round trips. |

The IPC frame decoder lives in the `wp` binary crate and is not reachable from here.

Some targets read the first bytes of the input as control data (piece count, policy, chunk sizes); see the doc comment at the top of each target.

## Running on Linux (the reference setup)

```sh
rustup toolchain install nightly --profile minimal
cargo +nightly install cargo-fuzz --locked
cd fuzz
cargo +nightly fuzz list
mkdir -p work/bencode_decode
cargo +nightly fuzz run bencode_decode work/bencode_decode corpus/bencode_decode -- -max_total_time=300
```

Pass a writable corpus directory first (`work/<target>`, ignored by git) and the committed seeds in `corpus/<target>` second, so new inputs never land among the seeds. Milestone 17 asks for an hour per target (`-max_total_time=3600`); add `-jobs=N -workers=N` to use more cores.

## Running on Windows (MSVC)

It works on recent nightlies, with one extra step: the AddressSanitizer runtime DLL must be on `PATH`, or every target exits with `STATUS_DLL_NOT_FOUND` (0xc0000135). It ships with the MSVC build tools, for example:

```sh
export PATH="/c/Program Files (x86)/Microsoft Visual Studio/18/BuildTools/VC/Tools/MSVC/<version>/bin/Hostx64/x64:$PATH"
```

Use the same MSVC version that links the targets. Windows runs are slower than Linux runs; use Linux for long sessions.

## Crashes

libFuzzer writes a crashing input to `artifacts/<target>/`. Minimise it with `cargo +nightly fuzz tmin <target> <file>`, copy the minimised input to `regressions/<target>/`, and add a regression unit test in the module that owns the parser. Replay one input with `cargo +nightly fuzz run <target> <file>`.

## CI

Not wired up yet. A scheduled GitHub Actions job on `ubuntu-latest` should run each target for a few minutes with the seeds in `corpus/` and fail on any crash, uploading `artifacts/` when it does.
