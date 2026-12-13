//! Every size cap and timeout in one place. Pure constants.

use std::time::Duration;

/// Maximum bencode nesting depth.
pub const BENCODE_MAX_DEPTH: usize = 64;
/// Maximum size of a .torrent file.
pub const TORRENT_FILE_MAX: usize = 32 * 1024 * 1024;
/// Maximum metadata size accepted from peers (BEP 9).
pub const METADATA_MAX: usize = 16 * 1024 * 1024;
/// Metadata piece size (BEP 9).
pub const METADATA_PIECE: usize = 16 * 1024;
/// Standard block size, and the largest block a peer may request.
pub const BLOCK_SIZE: u32 = 16 * 1024;
/// Largest extension message payload.
pub const EXTENSION_MESSAGE_MAX: usize = 1024 * 1024;
/// Largest tracker response body.
pub const TRACKER_BODY_MAX: usize = 1024 * 1024;
/// Largest DHT datagram.
pub const DHT_DATAGRAM_MAX: usize = 2 * 1024;
/// Largest IPC frame.
pub const IPC_FRAME_MAX: usize = 1024 * 1024;
/// Peer connections per torrent.
pub const PEERS_PER_TORRENT: usize = 50;
/// Peer connections in total.
pub const PEERS_TOTAL: usize = 200;
/// Initial request pipeline depth per peer.
pub const PIPELINE_DEPTH: usize = 16;
/// Total memory for partial piece buffers.
pub const PIECE_BUFFER_MAX: usize = 128 * 1024 * 1024;
/// Bad pieces before a peer is banned.
pub const BAD_PIECES_BAN: u32 = 3;
/// HTTP redirects followed.
pub const HTTP_REDIRECTS_MAX: usize = 3;
/// Torrent and file name length shown to users and agents.
pub const DISPLAY_TEXT_MAX: usize = 256;

/// Outbound TCP connect timeout.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Time allowed for the BitTorrent and MSE handshakes.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
/// A peer that sends nothing for this long is dropped.
pub const PEER_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Keep-alive is sent after this long without other traffic.
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(90);
/// A block request not answered in this time is given to another peer.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Total time for one HTTP or HTTPS tracker announce.
pub const TRACKER_TIMEOUT: Duration = Duration::from_secs(20);
/// How often the choker re-evaluates.
pub const CHOKE_INTERVAL: Duration = Duration::from_secs(10);
/// How often the optimistic unchoke rotates.
pub const OPTIMISTIC_INTERVAL: Duration = Duration::from_secs(30);
/// How often changed resume data is saved.
pub const RESUME_SAVE_INTERVAL: Duration = Duration::from_secs(30);
