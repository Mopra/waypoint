//! Pure: extension protocol (BEP 10), ut_metadata (BEP 9), ut_pex (BEP 11).
//!
//! These types encode and decode the payload of a `Message::Extended`; the
//! extended message id byte is handled by the peer wire codec. Every decoder
//! rejects payloads over `limits::EXTENSION_MESSAGE_MAX`.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use bencode::Value;
use sha1::{Digest, Sha1};

use crate::id::InfoHash;
use crate::limits;

/// Extended message id of the extension handshake.
pub const EXT_HANDSHAKE_ID: u8 = 0;
/// The id we ask peers to use when sending us ut_metadata messages.
pub const OUR_UT_METADATA: u8 = 1;
/// The id we ask peers to use when sending us ut_pex messages.
pub const OUR_UT_PEX: u8 = 2;
/// Extension name for BEP 9.
pub const UT_METADATA: &str = "ut_metadata";
/// Extension name for BEP 11.
pub const UT_PEX: &str = "ut_pex";
/// Request queue depth we advertise in `reqq`.
pub const OUR_REQQ: u32 = 250;
/// Most `added` peers (IPv4 and IPv6 together) per PEX message.
pub const PEX_MAX_ADDED: usize = 50;
/// Most `dropped` peers (IPv4 and IPv6 together) per PEX message.
pub const PEX_MAX_DROPPED: usize = 50;

/// PEX flag: prefers encryption.
pub const PEX_FLAG_ENCRYPTION: u8 = 0x01;
/// PEX flag: seed or upload only.
pub const PEX_FLAG_SEED: u8 = 0x02;
/// PEX flag: supports uTP.
pub const PEX_FLAG_UTP: u8 = 0x04;
/// PEX flag: supports the holepunch extension.
pub const PEX_FLAG_HOLEPUNCH: u8 = 0x08;
/// PEX flag: reachable (the sender made an outgoing connection to it).
pub const PEX_FLAG_REACHABLE: u8 = 0x10;

/// Extension message errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtError {
    /// The payload is not valid bencode.
    Bencode(bencode::Error),
    /// The payload exceeds `limits::EXTENSION_MESSAGE_MAX`.
    TooLarge(usize),
    /// The top level value is not a dictionary.
    NotADict,
    /// A required key is missing or has the wrong type or range.
    BadField(&'static str),
    /// A ut_metadata `msg_type` we do not know.
    UnknownMsgType(i64),
    /// Metadata size is zero or over `limits::METADATA_MAX`.
    BadMetadataSize(u64),
    /// A metadata piece index past the end.
    PieceOutOfRange(u32),
    /// A metadata piece of the wrong length.
    BadPieceLength {
        /// Piece index.
        piece: u32,
        /// Length received.
        len: usize,
    },
    /// `finish` was called before every piece arrived.
    Incomplete,
    /// The assembled metadata does not hash to the expected info hash.
    HashMismatch,
}

impl fmt::Display for ExtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bencode(e) => write!(f, "bad bencode in extension message: {e}"),
            Self::TooLarge(n) => write!(f, "extension message of {n} bytes is too large"),
            Self::NotADict => write!(f, "extension message is not a dictionary"),
            Self::BadField(k) => write!(f, "extension message field {k} is missing or invalid"),
            Self::UnknownMsgType(t) => write!(f, "unknown ut_metadata msg_type {t}"),
            Self::BadMetadataSize(n) => write!(f, "metadata size {n} is not allowed"),
            Self::PieceOutOfRange(p) => write!(f, "metadata piece {p} is out of range"),
            Self::BadPieceLength { piece, len } => {
                write!(
                    f,
                    "metadata piece {piece} has the wrong length ({len} bytes)"
                )
            }
            Self::Incomplete => write!(f, "metadata is not complete"),
            Self::HashMismatch => write!(f, "metadata does not match the info hash"),
        }
    }
}

impl std::error::Error for ExtError {}

impl From<bencode::Error> for ExtError {
    fn from(e: bencode::Error) -> Self {
        Self::Bencode(e)
    }
}

fn check_size(buf: &[u8]) -> Result<(), ExtError> {
    if buf.len() > limits::EXTENSION_MESSAGE_MAX {
        Err(ExtError::TooLarge(buf.len()))
    } else {
        Ok(())
    }
}

/// Decodes one bencoded dict at the start of `buf`; returns it and the bytes used.
fn leading_dict(buf: &[u8]) -> Result<(BTreeMap<Vec<u8>, Value>, usize), ExtError> {
    check_size(buf)?;
    match bencode::decode_prefix(buf)? {
        (Value::Dict(d), used) => Ok((d, used)),
        _ => Err(ExtError::NotADict),
    }
}

fn int(v: Option<&Value>) -> Option<i64> {
    v.and_then(Value::as_int)
}

fn uint(n: u64) -> Value {
    Value::Int(i64::try_from(n).unwrap_or(i64::MAX))
}

/// Cuts a string to at most `max` characters.
fn cap_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// The BEP 10 extension handshake (extended message id 0).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExtHandshake {
    /// Extension name to the id the sender wants to receive it on. Id 0 means disabled.
    pub m: BTreeMap<String, u8>,
    /// Size of the info dictionary in bytes (BEP 9).
    pub metadata_size: Option<u64>,
    /// Client name and version (`v`), capped to `limits::DISPLAY_TEXT_MAX` chars. Untrusted text.
    pub client: Option<String>,
    /// The sender's TCP listen port (`p`).
    pub listen_port: Option<u16>,
    /// The sender's request queue depth.
    pub reqq: Option<u32>,
    /// Our address as the sender sees it.
    pub yourip: Option<IpAddr>,
}

impl ExtHandshake {
    /// Our handshake. ut_pex is left out for private torrents.
    pub fn ours(metadata_size: Option<u64>, listen_port: u16, private: bool) -> Self {
        let mut m = BTreeMap::new();
        m.insert(UT_METADATA.to_owned(), OUR_UT_METADATA);
        if !private {
            m.insert(UT_PEX.to_owned(), OUR_UT_PEX);
        }
        Self {
            m,
            metadata_size,
            client: Some(format!("waypoint {}", env!("CARGO_PKG_VERSION"))),
            listen_port: Some(listen_port),
            reqq: Some(OUR_REQQ),
            yourip: None,
        }
    }

    /// Bencoded payload.
    pub fn encode(&self) -> Vec<u8> {
        let m = Value::dict(
            self.m
                .iter()
                .map(|(k, v)| (k.as_bytes(), Value::Int(i64::from(*v)))),
        );
        let mut pairs: Vec<(&[u8], Value)> = vec![(b"m", m)];
        if let Some(n) = self.metadata_size {
            pairs.push((b"metadata_size", uint(n)));
        }
        if let Some(p) = self.listen_port {
            pairs.push((b"p", Value::Int(i64::from(p))));
        }
        if let Some(q) = self.reqq {
            pairs.push((b"reqq", Value::Int(i64::from(q))));
        }
        if let Some(v) = &self.client {
            pairs.push((b"v", Value::from(v.as_str())));
        }
        if let Some(ip) = self.yourip {
            let bytes = match ip {
                IpAddr::V4(a) => a.octets().to_vec(),
                IpAddr::V6(a) => a.octets().to_vec(),
            };
            pairs.push((b"yourip", Value::from(bytes)));
        }
        bencode::encode(&Value::dict(pairs))
    }

    /// Decodes a handshake payload. Only `m` is required; optional fields with
    /// the wrong type or range are treated as absent, and `m` entries with a
    /// non UTF-8 name or an id outside 0 to 255 are skipped.
    pub fn decode(buf: &[u8]) -> Result<Self, ExtError> {
        let (d, _) = leading_dict(buf)?;
        let m_dict = d
            .get(b"m".as_slice())
            .and_then(Value::as_dict)
            .ok_or(ExtError::BadField("m"))?;
        let m = m_dict
            .iter()
            .filter_map(|(k, v)| {
                let name = std::str::from_utf8(k).ok()?;
                let id = u8::try_from(v.as_int()?).ok()?;
                Some((name.to_owned(), id))
            })
            .collect();
        let get = |k: &[u8]| d.get(k);
        Ok(Self {
            m,
            metadata_size: int(get(b"metadata_size")).and_then(|n| u64::try_from(n).ok()),
            client: get(b"v")
                .and_then(Value::as_bytes)
                .map(|b| cap_chars(&String::from_utf8_lossy(b), limits::DISPLAY_TEXT_MAX)),
            listen_port: int(get(b"p")).and_then(|n| u16::try_from(n).ok()),
            reqq: int(get(b"reqq")).and_then(|n| u32::try_from(n).ok()),
            yourip: get(b"yourip").and_then(Value::as_bytes).and_then(|b| {
                if let Ok(a) = <[u8; 4]>::try_from(b) {
                    Some(IpAddr::V4(Ipv4Addr::from(a)))
                } else if let Ok(a) = <[u8; 16]>::try_from(b) {
                    Some(IpAddr::V6(Ipv6Addr::from(a)))
                } else {
                    None
                }
            }),
        })
    }

    /// The id the peer wants for extension `name`, or `None` if absent or disabled (0).
    pub fn id_for(&self, name: &str) -> Option<u8> {
        self.m.get(name).copied().filter(|&id| id != 0)
    }
}

/// A BEP 9 ut_metadata message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetadataMsg {
    /// msg_type 0: ask for a piece.
    Request {
        /// Piece index.
        piece: u32,
    },
    /// msg_type 1: a piece of metadata.
    Data {
        /// Piece index.
        piece: u32,
        /// Size of the whole info dictionary.
        total_size: u64,
        /// Piece bytes (at most 16 KiB).
        data: Vec<u8>,
    },
    /// msg_type 2: the sender will not send this piece.
    Reject {
        /// Piece index.
        piece: u32,
    },
}

impl MetadataMsg {
    /// Encodes the payload: a bencoded dict, followed by the raw piece for `Data`.
    pub fn encode(&self) -> Vec<u8> {
        let (msg_type, piece) = match self {
            Self::Request { piece } => (0, piece),
            Self::Data { piece, .. } => (1, piece),
            Self::Reject { piece } => (2, piece),
        };
        let mut pairs: Vec<(&[u8], Value)> = vec![
            (b"msg_type", Value::Int(msg_type)),
            (b"piece", Value::Int(i64::from(*piece))),
        ];
        if let Self::Data { total_size, .. } = self {
            pairs.push((b"total_size", uint(*total_size)));
        }
        let mut out = bencode::encode(&Value::dict(pairs));
        if let Self::Data { data, .. } = self {
            out.extend_from_slice(data);
        }
        out
    }

    /// Decodes a payload. A `Data` piece longer than 16 KiB is an error; bytes
    /// after the dict of a `Request` or `Reject` are ignored.
    pub fn decode(buf: &[u8]) -> Result<Self, ExtError> {
        let (d, used) = leading_dict(buf)?;
        let msg_type = int(d.get(b"msg_type".as_slice())).ok_or(ExtError::BadField("msg_type"))?;
        let piece = int(d.get(b"piece".as_slice()))
            .and_then(|n| u32::try_from(n).ok())
            .ok_or(ExtError::BadField("piece"))?;
        match msg_type {
            0 => Ok(Self::Request { piece }),
            1 => {
                let total_size = int(d.get(b"total_size".as_slice()))
                    .and_then(|n| u64::try_from(n).ok())
                    .ok_or(ExtError::BadField("total_size"))?;
                let data = buf.get(used..).unwrap_or_default();
                if data.len() > limits::METADATA_PIECE {
                    return Err(ExtError::BadPieceLength {
                        piece,
                        len: data.len(),
                    });
                }
                Ok(Self::Data {
                    piece,
                    total_size,
                    data: data.to_vec(),
                })
            }
            2 => Ok(Self::Reject { piece }),
            other => Err(ExtError::UnknownMsgType(other)),
        }
    }
}

/// Number of 16 KiB metadata pieces for `size` bytes.
fn metadata_piece_count(size: u64) -> u64 {
    size.div_ceil(limits::METADATA_PIECE as u64)
}

/// Collects ut_metadata pieces and checks the result against the info hash.
#[derive(Debug, Clone)]
pub struct MetadataAssembler {
    size: u64,
    pieces: Vec<Option<Vec<u8>>>,
    received: u32,
}

impl MetadataAssembler {
    /// Starts assembling `size` bytes. Zero or over `limits::METADATA_MAX` is refused.
    pub fn new(size: u64) -> Result<Self, ExtError> {
        if size == 0 || size > limits::METADATA_MAX as u64 {
            return Err(ExtError::BadMetadataSize(size));
        }
        let count = usize::try_from(metadata_piece_count(size))
            .map_err(|_| ExtError::BadMetadataSize(size))?;
        Ok(Self {
            size,
            pieces: vec![None; count],
            received: 0,
        })
    }

    /// Total metadata size in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Number of pieces.
    pub fn piece_count(&self) -> u32 {
        u32::try_from(self.pieces.len()).unwrap_or(u32::MAX)
    }

    /// Lowest piece not yet received.
    pub fn next_wanted(&self) -> Option<u32> {
        let i = self.pieces.iter().position(Option::is_none)?;
        u32::try_from(i).ok()
    }

    /// Whether `piece` has been received.
    pub fn has(&self, piece: u32) -> bool {
        self.pieces.get(piece as usize).is_some_and(Option::is_some)
    }

    fn expected_len(&self, piece: u32) -> u64 {
        let start = u64::from(piece) * limits::METADATA_PIECE as u64;
        self.size
            .saturating_sub(start)
            .min(limits::METADATA_PIECE as u64)
    }

    /// Stores a piece. Every piece is 16 KiB except a shorter last one; a
    /// duplicate of a piece already held is ignored.
    pub fn insert(&mut self, piece: u32, data: &[u8]) -> Result<(), ExtError> {
        let expected = self.expected_len(piece);
        let slot = self
            .pieces
            .get_mut(piece as usize)
            .ok_or(ExtError::PieceOutOfRange(piece))?;
        if data.len() as u64 != expected {
            return Err(ExtError::BadPieceLength {
                piece,
                len: data.len(),
            });
        }
        if slot.is_none() {
            *slot = Some(data.to_vec());
            self.received = self.received.saturating_add(1);
        }
        Ok(())
    }

    /// True when every piece has arrived.
    pub fn is_complete(&self) -> bool {
        self.received as usize == self.pieces.len()
    }

    /// Joins the pieces and checks their SHA-1 against `expected`.
    /// On `HashMismatch` the caller drops the peer and starts over.
    pub fn finish(self, expected: &InfoHash) -> Result<Vec<u8>, ExtError> {
        if !self.is_complete() {
            return Err(ExtError::Incomplete);
        }
        let mut out = Vec::with_capacity(usize::try_from(self.size).unwrap_or(0));
        for p in self.pieces.into_iter().flatten() {
            out.extend_from_slice(&p);
        }
        let hash: [u8; 20] = Sha1::digest(&out).into();
        if &hash == expected.as_bytes() {
            Ok(out)
        } else {
            Err(ExtError::HashMismatch)
        }
    }
}

/// Piece `piece` of `info_bytes` for serving ut_metadata requests, `None` past the end.
pub fn metadata_piece(info_bytes: &[u8], piece: u32) -> Option<&[u8]> {
    let start = (piece as usize).checked_mul(limits::METADATA_PIECE)?;
    if start >= info_bytes.len() {
        return None;
    }
    let end = start
        .saturating_add(limits::METADATA_PIECE)
        .min(info_bytes.len());
    info_bytes.get(start..end)
}

/// A BEP 11 ut_pex message. IPv4 and IPv6 peers share the lists; encoding
/// splits them into `added`/`added6` and `dropped`/`dropped6`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Pex {
    /// Peers the sender connected to since its last message.
    pub added: Vec<SocketAddr>,
    /// One flag byte per entry of `added` (`PEX_FLAG_*`). Missing entries count as 0.
    pub added_flags: Vec<u8>,
    /// Peers the sender disconnected from.
    pub dropped: Vec<SocketAddr>,
}

fn put_compact(addr: &SocketAddr, v4: &mut Vec<u8>, v6: &mut Vec<u8>) -> bool {
    match addr {
        SocketAddr::V4(a) => {
            v4.extend_from_slice(&a.ip().octets());
            v4.extend_from_slice(&a.port().to_be_bytes());
            true
        }
        SocketAddr::V6(a) => {
            v6.extend_from_slice(&a.ip().octets());
            v6.extend_from_slice(&a.port().to_be_bytes());
            false
        }
    }
}

fn compact_v4(chunk: &[u8]) -> Option<SocketAddr> {
    let ip: [u8; 4] = chunk.get(..4)?.try_into().ok()?;
    let port: [u8; 2] = chunk.get(4..6)?.try_into().ok()?;
    Some(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::from(ip),
        u16::from_be_bytes(port),
    )))
}

fn compact_v6(chunk: &[u8]) -> Option<SocketAddr> {
    let ip: [u8; 16] = chunk.get(..16)?.try_into().ok()?;
    let port: [u8; 2] = chunk.get(16..18)?.try_into().ok()?;
    Some(SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::from(ip),
        u16::from_be_bytes(port),
        0,
        0,
    )))
}

/// Parses a compact peer list; its length must be a multiple of the entry size.
fn parse_compact(
    d: &BTreeMap<Vec<u8>, Value>,
    key: &'static str,
    size: usize,
    parse: fn(&[u8]) -> Option<SocketAddr>,
) -> Result<Vec<SocketAddr>, ExtError> {
    let Some(v) = d.get(key.as_bytes()) else {
        return Ok(Vec::new());
    };
    let bytes = v.as_bytes().ok_or(ExtError::BadField(key))?;
    if !bytes.len().is_multiple_of(size) {
        return Err(ExtError::BadField(key));
    }
    bytes
        .chunks_exact(size)
        .map(|c| parse(c).ok_or(ExtError::BadField(key)))
        .collect()
}

impl Pex {
    /// True when there is nothing to send.
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.dropped.is_empty()
    }

    /// Bencoded payload. Keeps at most `PEX_MAX_ADDED` added and
    /// `PEX_MAX_DROPPED` dropped peers (the first ones); the caller sends the
    /// rest in a later message.
    pub fn encode(&self) -> Vec<u8> {
        let (mut a4, mut a6, mut f4, mut f6) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for (i, addr) in self.added.iter().take(PEX_MAX_ADDED).enumerate() {
            let flag = self.added_flags.get(i).copied().unwrap_or(0);
            if put_compact(addr, &mut a4, &mut a6) {
                f4.push(flag);
            } else {
                f6.push(flag);
            }
        }
        let (mut d4, mut d6) = (Vec::new(), Vec::new());
        for addr in self.dropped.iter().take(PEX_MAX_DROPPED) {
            put_compact(addr, &mut d4, &mut d6);
        }
        let pairs: Vec<(&[u8], Value)> = vec![
            (b"added", Value::from(a4)),
            (b"added.f", Value::from(f4)),
            (b"added6", Value::from(a6)),
            (b"added6.f", Value::from(f6)),
            (b"dropped", Value::from(d4)),
            (b"dropped6", Value::from(d6)),
        ];
        bencode::encode(&Value::dict(pairs))
    }

    /// Decodes a payload. Missing keys are empty lists; a compact list whose
    /// length is not a multiple of 6 (IPv4) or 18 (IPv6) is an error. Peers
    /// past `PEX_MAX_ADDED` or `PEX_MAX_DROPPED` are cut off. `added_flags`
    /// always has one entry per `added` peer (0 where the sender gave none).
    pub fn decode(buf: &[u8]) -> Result<Self, ExtError> {
        let (d, _) = leading_dict(buf)?;
        let flags = |key: &[u8]| -> Vec<u8> {
            d.get(key)
                .and_then(Value::as_bytes)
                .map(<[u8]>::to_vec)
                .unwrap_or_default()
        };
        let a4 = parse_compact(&d, "added", 6, compact_v4)?;
        let a6 = parse_compact(&d, "added6", 18, compact_v6)?;
        let (f4, f6) = (flags(b"added.f"), flags(b"added6.f"));
        let mut added = Vec::new();
        let mut added_flags = Vec::new();
        let with_flags = a4
            .into_iter()
            .enumerate()
            .map(|(i, a)| (a, f4.get(i).copied().unwrap_or(0)))
            .chain(
                a6.into_iter()
                    .enumerate()
                    .map(|(i, a)| (a, f6.get(i).copied().unwrap_or(0))),
            );
        for (a, f) in with_flags.take(PEX_MAX_ADDED) {
            added.push(a);
            added_flags.push(f);
        }
        let mut dropped = parse_compact(&d, "dropped", 6, compact_v4)?;
        dropped.extend(parse_compact(&d, "dropped6", 18, compact_v6)?);
        dropped.truncate(PEX_MAX_DROPPED);
        Ok(Self {
            added,
            added_flags,
            dropped,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::Rng;

    fn info_hash_of(b: &[u8]) -> InfoHash {
        InfoHash(Sha1::digest(b).into())
    }

    #[test]
    fn bep10_example_byte_for_byte() {
        // BEP 10 example, with the byte lengths of the UTF-8 strings corrected.
        let raw = "d1:md11:LT_metadatai1e7:\u{b5}T_PEXi2ee1:pi6881e1:v13:\u{b5}Torrent 1.2e";
        let hs = ExtHandshake::decode(raw.as_bytes()).unwrap();
        assert_eq!(hs.id_for("LT_metadata"), Some(1));
        assert_eq!(hs.id_for("\u{b5}T_PEX"), Some(2));
        assert_eq!(hs.listen_port, Some(6881));
        assert_eq!(hs.client.as_deref(), Some("\u{b5}Torrent 1.2"));
        assert_eq!(hs.encode(), raw.as_bytes());
    }

    #[test]
    fn handshake_round_trip_and_fields() {
        let mut hs = ExtHandshake::ours(Some(31_235), 51_413, false);
        hs.yourip = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let back = ExtHandshake::decode(&hs.encode()).unwrap();
        assert_eq!(back, hs);
        assert_eq!(back.id_for(UT_METADATA), Some(OUR_UT_METADATA));
        assert_eq!(back.id_for(UT_PEX), Some(OUR_UT_PEX));
        assert_eq!(back.reqq, Some(OUR_REQQ));

        hs.yourip = Some(IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(ExtHandshake::decode(&hs.encode()).unwrap(), hs);
    }

    #[test]
    fn private_handshake_has_no_pex() {
        let hs = ExtHandshake::ours(None, 6881, true);
        assert_eq!(hs.id_for(UT_PEX), None);
        assert_eq!(hs.id_for(UT_METADATA), Some(OUR_UT_METADATA));
        assert!(!hs.encode().windows(6).any(|w| w == b"ut_pex"));
    }

    #[test]
    fn handshake_disabled_and_odd_fields() {
        let raw =
            b"d1:md11:ut_metadatai0e6:ut_pexi300e1:x1:ye13:metadata_sizei-5e1:pi70000e6:youripi3ee";
        let hs = ExtHandshake::decode(raw).unwrap();
        assert_eq!(hs.id_for(UT_METADATA), None);
        assert_eq!(hs.id_for(UT_PEX), None);
        assert_eq!(hs.metadata_size, None);
        assert_eq!(hs.listen_port, None);
        assert_eq!(hs.yourip, None);
        assert_eq!(
            ExtHandshake::decode(b"d1:pi1ee"),
            Err(ExtError::BadField("m"))
        );
        assert_eq!(ExtHandshake::decode(b"le"), Err(ExtError::NotADict));
        let long = format!("d1:mde1:v{}:{}e", 1000, "a".repeat(1000));
        let hs = ExtHandshake::decode(long.as_bytes()).unwrap();
        assert_eq!(hs.client.unwrap().len(), limits::DISPLAY_TEXT_MAX);
    }

    #[test]
    fn bep9_examples_byte_for_byte() {
        let req = MetadataMsg::Request { piece: 0 };
        assert_eq!(req.encode(), b"d8:msg_typei0e5:piecei0ee");
        assert_eq!(
            MetadataMsg::decode(b"d8:msg_typei0e5:piecei0ee").unwrap(),
            req
        );

        let mut data_raw = b"d8:msg_typei1e5:piecei0e10:total_sizei34256ee".to_vec();
        let tail = vec![b'x'; limits::METADATA_PIECE];
        data_raw.extend_from_slice(&tail);
        let data = MetadataMsg::Data {
            piece: 0,
            total_size: 34256,
            data: tail,
        };
        assert_eq!(data.encode(), data_raw);
        assert_eq!(MetadataMsg::decode(&data_raw).unwrap(), data);

        let rej = MetadataMsg::Reject { piece: 0 };
        assert_eq!(rej.encode(), b"d8:msg_typei2e5:piecei0ee");
        assert_eq!(
            MetadataMsg::decode(b"d8:msg_typei2e5:piecei0ee").unwrap(),
            rej
        );
    }

    #[test]
    fn metadata_msg_errors() {
        assert_eq!(
            MetadataMsg::decode(b"d8:msg_typei3e5:piecei0ee"),
            Err(ExtError::UnknownMsgType(3))
        );
        assert_eq!(
            MetadataMsg::decode(b"d8:msg_typei0e5:piecei-1ee"),
            Err(ExtError::BadField("piece"))
        );
        assert_eq!(
            MetadataMsg::decode(b"d8:msg_typei1e5:piecei0ee"),
            Err(ExtError::BadField("total_size"))
        );
        let mut big = b"d8:msg_typei1e5:piecei0e10:total_sizei99999ee".to_vec();
        big.extend(vec![0; limits::METADATA_PIECE + 1]);
        assert!(matches!(
            MetadataMsg::decode(&big),
            Err(ExtError::BadPieceLength { .. })
        ));
        let huge = vec![b'd'; limits::EXTENSION_MESSAGE_MAX + 1];
        assert!(matches!(
            MetadataMsg::decode(&huge),
            Err(ExtError::TooLarge(_))
        ));
    }

    #[test]
    fn assembler_round_trip_with_short_last_piece() {
        let mut rng = Rng::new(9);
        let info = rng.bytes(2 * limits::METADATA_PIECE + 1000);
        let hash = info_hash_of(&info);
        let mut asm = MetadataAssembler::new(info.len() as u64).unwrap();
        assert_eq!(asm.piece_count(), 3);
        assert_eq!(metadata_piece(&info, 2).unwrap().len(), 1000);
        assert_eq!(metadata_piece(&info, 3), None);
        for p in [2, 0] {
            asm.insert(p, metadata_piece(&info, p).unwrap()).unwrap();
        }
        assert_eq!(asm.next_wanted(), Some(1));
        assert!(!asm.is_complete());
        // Duplicate is ignored.
        asm.insert(0, metadata_piece(&info, 0).unwrap()).unwrap();
        assert_eq!(asm.clone().finish(&hash), Err(ExtError::Incomplete));
        asm.insert(1, metadata_piece(&info, 1).unwrap()).unwrap();
        assert!(asm.is_complete());
        assert_eq!(asm.next_wanted(), None);
        assert_eq!(asm.finish(&hash).unwrap(), info);
    }

    #[test]
    fn assembler_rejects_bad_input() {
        assert_eq!(
            MetadataAssembler::new(0).err(),
            Some(ExtError::BadMetadataSize(0))
        );
        let over = limits::METADATA_MAX as u64 + 1;
        assert_eq!(
            MetadataAssembler::new(over).err(),
            Some(ExtError::BadMetadataSize(over))
        );
        assert!(MetadataAssembler::new(limits::METADATA_MAX as u64).is_ok());

        let mut asm = MetadataAssembler::new(20_000).unwrap();
        assert_eq!(asm.insert(2, &[0; 10]), Err(ExtError::PieceOutOfRange(2)));
        assert!(matches!(
            asm.insert(0, &[0; 100]),
            Err(ExtError::BadPieceLength { .. })
        ));
        assert!(matches!(
            asm.insert(1, &[0; limits::METADATA_PIECE]),
            Err(ExtError::BadPieceLength { .. })
        ));
        assert_eq!(
            asm.clone().finish(&InfoHash([0; 20])),
            Err(ExtError::Incomplete)
        );
        asm.insert(0, &[1; limits::METADATA_PIECE]).unwrap();
        asm.insert(1, &[2; 20_000 - limits::METADATA_PIECE])
            .unwrap();
        assert_eq!(asm.finish(&InfoHash([0; 20])), Err(ExtError::HashMismatch));
    }

    #[test]
    fn single_piece_metadata() {
        let info = b"d4:name1:a12:piece lengthi16384ee".to_vec();
        let mut asm = MetadataAssembler::new(info.len() as u64).unwrap();
        assert_eq!(asm.piece_count(), 1);
        asm.insert(0, metadata_piece(&info, 0).unwrap()).unwrap();
        assert_eq!(asm.finish(&info_hash_of(&info)).unwrap(), info);
        assert_eq!(metadata_piece(&[], 0), None);
        assert_eq!(metadata_piece(&info, u32::MAX), None);
    }

    fn v4(a: u8, port: u16) -> SocketAddr {
        SocketAddr::from(([10, 0, 0, a], port))
    }

    fn v6(a: u16, port: u16) -> SocketAddr {
        SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, a), port))
    }

    #[test]
    fn pex_round_trip_mixed_families() {
        let pex = Pex {
            added: vec![v4(1, 6881), v6(1, 51413), v4(2, 1)],
            added_flags: vec![PEX_FLAG_SEED, PEX_FLAG_ENCRYPTION, PEX_FLAG_REACHABLE],
            dropped: vec![v4(3, 2), v6(2, 3)],
        };
        let back = Pex::decode(&pex.encode()).unwrap();
        // Decoding lists IPv4 peers before IPv6 peers.
        assert_eq!(back.added, vec![v4(1, 6881), v4(2, 1), v6(1, 51413)]);
        assert_eq!(
            back.added_flags,
            vec![PEX_FLAG_SEED, PEX_FLAG_REACHABLE, PEX_FLAG_ENCRYPTION]
        );
        assert_eq!(back.dropped, pex.dropped);

        // Exact wire form for a small IPv4 only message.
        let small = Pex {
            added: vec![v4(1, 0x1ae1)],
            added_flags: vec![],
            dropped: vec![],
        };
        let mut want = b"d5:added6:\x0a\x00\x00\x01\x1a\xe17:added.f1:\x00".to_vec();
        want.extend_from_slice(b"6:added60:8:added6.f0:7:dropped0:8:dropped60:e");
        assert_eq!(small.encode(), want);
        let back = Pex::decode(&want).unwrap();
        assert_eq!(back.added, small.added);
        assert_eq!(back.added_flags, vec![0]);
    }

    #[test]
    fn pex_caps() {
        let many: Vec<SocketAddr> = (0..120u16).map(|i| v4(1, i)).collect();
        let pex = Pex {
            added: many.clone(),
            added_flags: vec![PEX_FLAG_SEED; 120],
            dropped: many.clone(),
        };
        let back = Pex::decode(&pex.encode()).unwrap();
        assert_eq!(back.added, many[..PEX_MAX_ADDED]);
        assert_eq!(back.added_flags, vec![PEX_FLAG_SEED; PEX_MAX_ADDED]);
        assert_eq!(back.dropped, many[..PEX_MAX_DROPPED]);

        // A peer that sends more than the cap is cut off on decode.
        let mut compact = Vec::new();
        for a in &many {
            let mut six = Vec::new();
            put_compact(a, &mut compact, &mut six);
        }
        let mut raw = format!("d5:added{}:", compact.len()).into_bytes();
        raw.extend_from_slice(&compact);
        raw.push(b'e');
        let back = Pex::decode(&raw).unwrap();
        assert_eq!(back.added.len(), PEX_MAX_ADDED);
        assert_eq!(back.added_flags.len(), PEX_MAX_ADDED);
    }

    #[test]
    fn pex_bad_lengths() {
        assert_eq!(
            Pex::decode(b"d5:added5:abcdee"),
            Err(ExtError::BadField("added"))
        );
        assert_eq!(
            Pex::decode(b"d8:dropped64:abcde"),
            Err(ExtError::BadField("dropped6"))
        );
        assert_eq!(Pex::decode(b"de").unwrap(), Pex::default());
    }

    #[test]
    fn random_bytes_never_panic() {
        let mut rng = Rng::new(7);
        let prefixes: [&[u8]; 4] = [b"", b"d8:msg_typei1e5:piecei0e", b"d1:md", b"d5:added"];
        for _ in 0..3000 {
            let mut buf = prefixes[rng.below(4) as usize].to_vec();
            let n = rng.below(80) as usize;
            buf.extend(rng.bytes(n));
            let _ = ExtHandshake::decode(&buf);
            let _ = MetadataMsg::decode(&buf);
            let _ = Pex::decode(&buf);
            let mut asm = MetadataAssembler::new(1 + rng.below(40_000)).unwrap();
            let _ = asm.insert(rng.below(4) as u32, &buf);
        }
    }
}
