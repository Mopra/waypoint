//! Pure: the BitTorrent handshake and peer wire message codec (BEP 3).
//!
//! Covers every BEP 3 message plus `port` (id 9, BEP 5) and `extended`
//! (id 20, BEP 10). [`Decoder`] is incremental: push bytes as they arrive and
//! pull whole messages out.
//!
//! Unknown message ids: [`Decoder::next`] skips the whole frame and returns
//! [`PeerError::UnknownMessage`]. The decoder stays in sync, so a caller that
//! wants to ignore unknown messages just calls `next` again. Every other frame
//! level error ([`PeerError::BadPayloadLength`]) is also consumed and leaves the
//! decoder in sync. [`PeerError::MessageTooLong`] is not consumed: the body is
//! never buffered, the stream cannot be resynchronised and the decoder returns
//! the same error on every later call. Drop the peer.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

pub mod choke;
pub mod conn;
pub mod ext;
pub mod mse;

use std::fmt;

use crate::id::{InfoHash, PeerId};
use crate::limits;

/// Length of the BitTorrent handshake in bytes.
pub const HANDSHAKE_LEN: usize = 68;
/// Protocol string sent at the start of the handshake.
pub const PROTOCOL: &[u8; 19] = b"BitTorrent protocol";

/// Reserved byte 5, bit 0x10: extension protocol (BEP 10).
const EXT_BYTE: usize = 5;
const EXT_BIT: u8 = 0x10;
/// Reserved byte 7, bit 0x01: DHT (BEP 5).
const DHT_BYTE: usize = 7;
const DHT_BIT: u8 = 0x01;

/// Message ids.
const ID_CHOKE: u8 = 0;
const ID_UNCHOKE: u8 = 1;
const ID_INTERESTED: u8 = 2;
const ID_NOT_INTERESTED: u8 = 3;
const ID_HAVE: u8 = 4;
const ID_BITFIELD: u8 = 5;
const ID_REQUEST: u8 = 6;
const ID_PIECE: u8 = 7;
const ID_CANCEL: u8 = 8;
const ID_PORT: u8 = 9;
const ID_EXTENDED: u8 = 20;

/// Compact the decoder buffer once this many consumed bytes sit at its front
/// and they make up at least half of it.
const COMPACT_THRESHOLD: usize = 64 * 1024;

/// The 68 byte handshake that opens every peer connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Handshake {
    /// Reserved bytes, used to signal extensions.
    pub reserved: [u8; 8],
    /// Torrent the connection is about.
    pub info_hash: InfoHash,
    /// The sender's peer id.
    pub peer_id: PeerId,
}

impl Handshake {
    /// Builds a handshake, setting the extension and DHT bits as asked.
    pub fn new(info_hash: InfoHash, peer_id: PeerId, extensions: bool, dht: bool) -> Self {
        let mut reserved = [0u8; 8];
        if extensions {
            reserved[EXT_BYTE] |= EXT_BIT;
        }
        if dht {
            reserved[DHT_BYTE] |= DHT_BIT;
        }
        Self {
            reserved,
            info_hash,
            peer_id,
        }
    }

    /// Encodes to the 68 wire bytes.
    pub fn encode(&self) -> [u8; HANDSHAKE_LEN] {
        let mut out = [0u8; HANDSHAKE_LEN];
        out[0] = 19;
        out[1..20].copy_from_slice(PROTOCOL);
        out[20..28].copy_from_slice(&self.reserved);
        out[28..48].copy_from_slice(self.info_hash.as_bytes());
        out[48..68].copy_from_slice(self.peer_id.as_bytes());
        out
    }

    /// Decodes the first 68 bytes of `buf`. Bytes after them are ignored.
    /// The caller checks the info hash.
    pub fn decode(buf: &[u8]) -> Result<Self, PeerError> {
        let hs: &[u8; HANDSHAKE_LEN] = buf
            .get(..HANDSHAKE_LEN)
            .and_then(|b| b.try_into().ok())
            .ok_or(PeerError::Truncated)?;
        let (pstrlen, rest) = hs.split_at(1);
        let (pstr, rest) = rest.split_at(19);
        let (reserved, rest) = rest.split_at(8);
        let (info_hash, peer_id) = rest.split_at(20);
        if pstrlen != [19] || pstr != PROTOCOL {
            return Err(PeerError::BadProtocol);
        }
        let to20 = |b: &[u8]| -> Result<[u8; 20], PeerError> {
            b.try_into().map_err(|_| PeerError::Truncated)
        };
        Ok(Self {
            reserved: reserved.try_into().map_err(|_| PeerError::Truncated)?,
            info_hash: InfoHash(to20(info_hash)?),
            peer_id: PeerId(to20(peer_id)?),
        })
    }

    /// True when the peer set the extension protocol bit (BEP 10).
    pub fn supports_extensions(&self) -> bool {
        self.reserved
            .get(EXT_BYTE)
            .is_some_and(|b| b & EXT_BIT != 0)
    }

    /// True when the peer set the DHT bit (BEP 5).
    pub fn supports_dht(&self) -> bool {
        self.reserved
            .get(DHT_BYTE)
            .is_some_and(|b| b & DHT_BIT != 0)
    }
}

/// One block of a piece: used by `request`, `cancel` and the picker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BlockRef {
    /// Piece index.
    pub index: u32,
    /// Byte offset inside the piece.
    pub begin: u32,
    /// Block length in bytes.
    pub length: u32,
}

/// A peer wire message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// Zero length frame.
    KeepAlive,
    /// id 0.
    Choke,
    /// id 1.
    Unchoke,
    /// id 2.
    Interested,
    /// id 3.
    NotInterested,
    /// id 4: the sender has this piece.
    Have(u32),
    /// id 5: raw bitfield bytes (the caller checks spare bits against the piece count).
    Bitfield(Vec<u8>),
    /// id 6. A length over `limits::BLOCK_SIZE` decodes fine; the caller drops the peer.
    Request(BlockRef),
    /// id 7: a block of data.
    Piece {
        /// Piece index.
        index: u32,
        /// Byte offset inside the piece.
        begin: u32,
        /// Block bytes.
        data: Vec<u8>,
    },
    /// id 8.
    Cancel(BlockRef),
    /// id 9: the sender's DHT port (BEP 5).
    Port(u16),
    /// id 20: extension message (BEP 10). `id` 0 is the extension handshake.
    Extended {
        /// Extended message id.
        id: u8,
        /// Bencoded payload, possibly followed by raw data.
        payload: Vec<u8>,
    },
}

/// Handshake and message codec errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerError {
    /// Fewer than 68 bytes were given to [`Handshake::decode`].
    Truncated,
    /// The handshake did not start with 19 "BitTorrent protocol".
    BadProtocol,
    /// A length prefix over the decoder's maximum. Fatal for the stream.
    MessageTooLong {
        /// Length prefix received.
        len: usize,
        /// Decoder maximum.
        max: usize,
    },
    /// A known message with the wrong payload size. The frame was skipped.
    BadPayloadLength {
        /// Message id.
        id: u8,
        /// Payload length (without the id byte).
        len: usize,
    },
    /// An unknown message id. The frame was skipped; the caller may ignore it.
    UnknownMessage {
        /// Message id.
        id: u8,
        /// Payload length (without the id byte).
        len: usize,
    },
}

impl fmt::Display for PeerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "handshake shorter than {HANDSHAKE_LEN} bytes"),
            Self::BadProtocol => write!(f, "not a BitTorrent handshake"),
            Self::MessageTooLong { len, max } => {
                write!(f, "message of {len} bytes exceeds the limit of {max}")
            }
            Self::BadPayloadLength { id, len } => {
                write!(
                    f,
                    "message id {id} has a payload of the wrong size ({len} bytes)"
                )
            }
            Self::UnknownMessage { id, len } => {
                write!(f, "unknown message id {id} ({len} byte payload)")
            }
        }
    }
}

impl std::error::Error for PeerError {}

impl PeerError {
    /// True when the decoder skipped the bad frame and can keep going.
    pub fn is_recoverable(&self) -> bool {
        matches!(
            self,
            Self::UnknownMessage { .. } | Self::BadPayloadLength { .. }
        )
    }
}

/// Length as a u32 for a frame header. Lengths over u32::MAX cannot be framed;
/// callers never build them (blocks are 16 KiB, payloads are capped).
fn len32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn put_header(out: &mut Vec<u8>, body_len: usize, id: u8) {
    out.extend_from_slice(&len32(body_len.saturating_add(1)).to_be_bytes());
    out.push(id);
}

fn put_block(out: &mut Vec<u8>, id: u8, b: &BlockRef) {
    put_header(out, 12, id);
    out.extend_from_slice(&b.index.to_be_bytes());
    out.extend_from_slice(&b.begin.to_be_bytes());
    out.extend_from_slice(&b.length.to_be_bytes());
}

/// Appends the framed message (length prefix included) to `out`.
pub fn encode(msg: &Message, out: &mut Vec<u8>) {
    match msg {
        Message::KeepAlive => out.extend_from_slice(&[0, 0, 0, 0]),
        Message::Choke => put_header(out, 0, ID_CHOKE),
        Message::Unchoke => put_header(out, 0, ID_UNCHOKE),
        Message::Interested => put_header(out, 0, ID_INTERESTED),
        Message::NotInterested => put_header(out, 0, ID_NOT_INTERESTED),
        Message::Have(i) => {
            put_header(out, 4, ID_HAVE);
            out.extend_from_slice(&i.to_be_bytes());
        }
        Message::Bitfield(bits) => {
            put_header(out, bits.len(), ID_BITFIELD);
            out.extend_from_slice(bits);
        }
        Message::Request(b) => put_block(out, ID_REQUEST, b),
        Message::Piece { index, begin, data } => {
            put_header(out, data.len().saturating_add(8), ID_PIECE);
            out.extend_from_slice(&index.to_be_bytes());
            out.extend_from_slice(&begin.to_be_bytes());
            out.extend_from_slice(data);
        }
        Message::Cancel(b) => put_block(out, ID_CANCEL, b),
        Message::Port(p) => {
            put_header(out, 2, ID_PORT);
            out.extend_from_slice(&p.to_be_bytes());
        }
        Message::Extended { id, payload } => {
            put_header(out, payload.len().saturating_add(1), ID_EXTENDED);
            out.push(*id);
            out.extend_from_slice(payload);
        }
    }
}

/// Largest frame body (length prefix value) to accept for a torrent with
/// `piece_count` pieces: the largest of a full bitfield, a 16 KiB block with
/// its header, and an extension message (PLAN 4.5).
pub fn max_message_len(piece_count: u32) -> usize {
    let bitfield = 1 + (piece_count as usize).div_ceil(8);
    let piece = 9 + limits::BLOCK_SIZE as usize;
    let extended = 2 + limits::EXTENSION_MESSAGE_MAX;
    bitfield.max(piece).max(extended)
}

fn be32(b: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(..4)?.try_into().ok()?))
}

fn block_ref(p: &[u8]) -> Option<BlockRef> {
    Some(BlockRef {
        index: be32(p.get(0..4)?)?,
        begin: be32(p.get(4..8)?)?,
        length: be32(p.get(8..12)?)?,
    })
}

/// Parses one frame body: `id` and its payload.
fn parse_body(id: u8, p: &[u8]) -> Result<Message, PeerError> {
    let len = p.len();
    let bad = || PeerError::BadPayloadLength { id, len };
    let exact = |n: usize| if len == n { Ok(()) } else { Err(bad()) };
    match id {
        ID_CHOKE => exact(0).map(|()| Message::Choke),
        ID_UNCHOKE => exact(0).map(|()| Message::Unchoke),
        ID_INTERESTED => exact(0).map(|()| Message::Interested),
        ID_NOT_INTERESTED => exact(0).map(|()| Message::NotInterested),
        ID_HAVE => {
            exact(4)?;
            be32(p).map(Message::Have).ok_or_else(bad)
        }
        ID_BITFIELD => Ok(Message::Bitfield(p.to_vec())),
        ID_REQUEST | ID_CANCEL => {
            exact(12)?;
            let b = block_ref(p).ok_or_else(bad)?;
            Ok(if id == ID_REQUEST {
                Message::Request(b)
            } else {
                Message::Cancel(b)
            })
        }
        ID_PIECE => {
            let (head, data) = p.split_at_checked(8).ok_or_else(bad)?;
            Ok(Message::Piece {
                index: be32(head).ok_or_else(bad)?,
                begin: be32(head.get(4..).ok_or_else(bad)?).ok_or_else(bad)?,
                data: data.to_vec(),
            })
        }
        ID_PORT => {
            exact(2)?;
            let b: [u8; 2] = p.try_into().map_err(|_| bad())?;
            Ok(Message::Port(u16::from_be_bytes(b)))
        }
        ID_EXTENDED => {
            let (&ext_id, payload) = p.split_first().ok_or_else(bad)?;
            Ok(Message::Extended {
                id: ext_id,
                payload: payload.to_vec(),
            })
        }
        _ => Err(PeerError::UnknownMessage { id, len }),
    }
}

/// Incremental message decoder. Push bytes, pull whole messages.
///
/// Consumed bytes are tracked with a read offset and the buffer is compacted
/// only when the consumed prefix is large and at least half the buffer, so
/// decoding is linear in the bytes pushed.
#[derive(Debug, Clone)]
pub struct Decoder {
    buf: Vec<u8>,
    pos: usize,
    max_len: usize,
}

impl Decoder {
    /// A decoder that rejects frames whose length prefix exceeds `max_len`
    /// (see [`max_message_len`]).
    pub fn new(max_len: usize) -> Self {
        Self {
            buf: Vec::new(),
            pos: 0,
            max_len,
        }
    }

    /// Appends received bytes.
    pub fn push(&mut self, bytes: &[u8]) {
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= COMPACT_THRESHOLD && self.pos * 2 >= self.buf.len() {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        self.buf.extend_from_slice(bytes);
    }

    /// Next whole message, `Ok(None)` when more bytes are needed.
    /// See the module docs for which errors leave the decoder usable.
    // Not an Iterator: it returns a Result and `Ok(None)` only means "wait".
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<Option<Message>, PeerError> {
        let avail = self.buf.get(self.pos..).unwrap_or_default();
        let Some(len) = be32(avail) else {
            return Ok(None);
        };
        let len = len as usize;
        if len > self.max_len {
            return Err(PeerError::MessageTooLong {
                len,
                max: self.max_len,
            });
        }
        let Some(frame) = avail.get(4..).and_then(|r| r.get(..len)) else {
            return Ok(None);
        };
        let result = match frame.split_first() {
            None => Ok(Message::KeepAlive),
            Some((&id, payload)) => parse_body(id, payload),
        };
        self.pos = self.pos.saturating_add(4).saturating_add(len);
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        result.map(Some)
    }

    /// Bytes pushed but not yet consumed as messages.
    pub fn buffered(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::Rng;

    fn sample_messages() -> Vec<Message> {
        let b = BlockRef {
            index: 7,
            begin: 16384,
            length: 16384,
        };
        vec![
            Message::KeepAlive,
            Message::Choke,
            Message::Unchoke,
            Message::Interested,
            Message::NotInterested,
            Message::Have(0xdead_beef),
            Message::Bitfield(vec![0xff, 0x80]),
            Message::Bitfield(vec![]),
            Message::Request(b),
            Message::Piece {
                index: 3,
                begin: 32768,
                data: (0..=255).collect(),
            },
            Message::Piece {
                index: 0,
                begin: 0,
                data: vec![],
            },
            Message::Cancel(b),
            Message::Port(6881),
            Message::Extended {
                id: 0,
                payload: b"d1:md11:ut_metadatai1eee".to_vec(),
            },
            Message::Extended {
                id: 3,
                payload: vec![],
            },
        ]
    }

    fn encode_all(msgs: &[Message]) -> Vec<u8> {
        let mut out = Vec::new();
        for m in msgs {
            encode(m, &mut out);
        }
        out
    }

    fn drain(d: &mut Decoder) -> Vec<Message> {
        let mut got = Vec::new();
        while let Some(m) = d.next().unwrap() {
            got.push(m);
        }
        got
    }

    #[test]
    fn handshake_round_trip_and_bits() {
        let ih = InfoHash([1; 20]);
        let pid = PeerId::ours([2; 12]);
        for (ext, dht) in [(false, false), (true, false), (false, true), (true, true)] {
            let hs = Handshake::new(ih, pid, ext, dht);
            let bytes = hs.encode();
            assert_eq!(bytes.len(), HANDSHAKE_LEN);
            assert_eq!(bytes[0], 19);
            assert_eq!(&bytes[1..20], PROTOCOL);
            assert_eq!(bytes[25] & 0x10 != 0, ext);
            assert_eq!(bytes[27] & 0x01 != 0, dht);
            let back = Handshake::decode(&bytes).unwrap();
            assert_eq!(back, hs);
            assert_eq!(back.supports_extensions(), ext);
            assert_eq!(back.supports_dht(), dht);
        }
    }

    #[test]
    fn handshake_errors() {
        let hs = Handshake::new(InfoHash([1; 20]), PeerId([3; 20]), true, true).encode();
        assert_eq!(Handshake::decode(&hs[..67]), Err(PeerError::Truncated));
        let mut bad = hs;
        bad[0] = 18;
        assert_eq!(Handshake::decode(&bad), Err(PeerError::BadProtocol));
        let mut bad = hs;
        bad[5] = b'x';
        assert_eq!(Handshake::decode(&bad), Err(PeerError::BadProtocol));
        let mut long = hs.to_vec();
        long.extend_from_slice(b"extra");
        assert!(Handshake::decode(&long).is_ok());
    }

    #[test]
    fn known_wire_bytes() {
        let mut out = Vec::new();
        encode(&Message::Have(1), &mut out);
        assert_eq!(out, [0, 0, 0, 5, 4, 0, 0, 0, 1]);
        out.clear();
        encode(
            &Message::Request(BlockRef {
                index: 1,
                begin: 2,
                length: 3,
            }),
            &mut out,
        );
        assert_eq!(out, [0, 0, 0, 13, 6, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3]);
        out.clear();
        encode(&Message::Port(0x1ae1), &mut out);
        assert_eq!(out, [0, 0, 0, 3, 9, 0x1a, 0xe1]);
    }

    #[test]
    fn round_trip_every_message() {
        let msgs = sample_messages();
        let mut d = Decoder::new(max_message_len(1000));
        d.push(&encode_all(&msgs));
        assert_eq!(drain(&mut d), msgs);
        assert_eq!(d.buffered(), 0);
    }

    #[test]
    fn truncated_frames_wait_for_more() {
        let msgs = sample_messages();
        for m in &msgs {
            let mut bytes = Vec::new();
            encode(m, &mut bytes);
            let mut d = Decoder::new(max_message_len(10));
            d.push(&bytes[..bytes.len() - 1]);
            assert_eq!(d.next(), Ok(None));
            assert_eq!(d.buffered(), bytes.len() - 1);
            d.push(&bytes[bytes.len() - 1..]);
            assert_eq!(d.next(), Ok(Some(m.clone())));
        }
    }

    #[test]
    fn oversized_frame_rejected_before_body() {
        let max = max_message_len(8);
        let mut d = Decoder::new(max);
        let len = u32::try_from(max + 1).unwrap();
        d.push(&len.to_be_bytes());
        let err = d.next().unwrap_err();
        assert_eq!(err, PeerError::MessageTooLong { len: max + 1, max });
        assert!(!err.is_recoverable());
        // Sticky.
        assert_eq!(d.next().unwrap_err(), err);
        let mut d = Decoder::new(max);
        d.push(&u32::MAX.to_be_bytes());
        assert!(matches!(d.next(), Err(PeerError::MessageTooLong { .. })));
    }

    #[test]
    fn max_len_covers_bitfield_block_and_extension() {
        assert_eq!(max_message_len(0), 2 + limits::EXTENSION_MESSAGE_MAX);
        let huge = 100_000_000u32;
        assert_eq!(max_message_len(huge), 1 + (huge as usize).div_ceil(8));
        assert!(max_message_len(1) >= 9 + limits::BLOCK_SIZE as usize);
    }

    #[test]
    fn wrong_fixed_sizes_are_errors_and_skipped() {
        // (id, payload length) pairs that are wrong.
        let cases: &[(u8, usize)] = &[
            (0, 1),
            (1, 2),
            (2, 4),
            (3, 1),
            (4, 3),
            (4, 5),
            (6, 11),
            (6, 13),
            (7, 7),
            (8, 0),
            (9, 1),
            (9, 3),
            (20, 0),
        ];
        for &(id, len) in cases {
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&u32::try_from(len + 1).unwrap().to_be_bytes());
            bytes.push(id);
            bytes.extend(std::iter::repeat_n(0u8, len));
            encode(&Message::Interested, &mut bytes);
            let mut d = Decoder::new(1 << 20);
            d.push(&bytes);
            let err = d.next().unwrap_err();
            assert_eq!(
                err,
                PeerError::BadPayloadLength { id, len },
                "id {id} len {len}"
            );
            assert!(err.is_recoverable());
            assert_eq!(d.next(), Ok(Some(Message::Interested)));
        }
    }

    #[test]
    fn unknown_ids_are_skipped() {
        let mut bytes = vec![0, 0, 0, 3, 13, 9, 9];
        encode(&Message::Choke, &mut bytes);
        let mut d = Decoder::new(100);
        d.push(&bytes);
        let err = d.next().unwrap_err();
        assert_eq!(err, PeerError::UnknownMessage { id: 13, len: 2 });
        assert!(err.is_recoverable());
        assert_eq!(d.next(), Ok(Some(Message::Choke)));
        assert_eq!(d.next(), Ok(None));
    }

    #[test]
    fn any_split_yields_the_same_messages() {
        let msgs = sample_messages();
        let stream = encode_all(&msgs);
        let mut rng = Rng::new(0x5eed);
        for _ in 0..300 {
            let mut d = Decoder::new(max_message_len(1000));
            let mut got = Vec::new();
            let mut i = 0;
            while i < stream.len() {
                let n = 1 + rng.below(40) as usize;
                let end = (i + n).min(stream.len());
                d.push(&stream[i..end]);
                got.extend(drain(&mut d));
                i = end;
            }
            assert_eq!(got, msgs);
            assert_eq!(d.buffered(), 0);
        }
    }

    #[test]
    fn compaction_keeps_partial_frames() {
        // Enough small frames to cross the compaction threshold, pushed with a
        // partial frame left at the end of every push.
        let msgs: Vec<Message> = (0..40_000).map(Message::Have).collect();
        let stream = encode_all(&msgs);
        let mut d = Decoder::new(100);
        let mut got = Vec::new();
        for chunk in stream.chunks(7001) {
            d.push(chunk);
            got.extend(drain(&mut d));
            assert!(d.buf.len() < 2 * COMPACT_THRESHOLD + 7001);
        }
        assert_eq!(got, msgs);
    }

    #[test]
    fn random_bytes_never_panic() {
        let mut rng = Rng::new(42);
        for _ in 0..2000 {
            let len = rng.below(300) as usize;
            let mut bytes = rng.bytes(len);
            // Bias the length prefixes towards small values so bodies get parsed.
            if rng.below(2) == 0
                && let Some(b) = bytes.get_mut(..3)
            {
                b.fill(0);
            }
            let _ = Handshake::decode(&bytes);
            let mut d = Decoder::new(256);
            d.push(&bytes);
            for _ in 0..100 {
                match d.next() {
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(e) if e.is_recoverable() => {}
                    Err(_) => break,
                }
            }
        }
    }
}
