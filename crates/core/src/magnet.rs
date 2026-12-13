//! Magnet links: parsing magnet URIs into an info hash, name and trackers.
//!
//! Pure. Supports `xt=urn:btih:` in hex (40 characters) and base32 (32
//! characters), `dn`, repeated `tr` and `x.pe` (BEP 9). Unknown keys are ignored.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

use std::fmt;
use std::net::SocketAddr;

use crate::id::{InfoHash, hex_encode};

/// Longest magnet URI accepted, in bytes.
pub const MAGNET_URI_MAX: usize = 8 * 1024;
/// Most trackers kept from one magnet link; extra ones are dropped.
pub const MAGNET_TRACKERS_MAX: usize = 64;
/// Most `x.pe` peers kept from one magnet link; extra ones are dropped.
pub const MAGNET_PEERS_MAX: usize = 64;

/// A parsed magnet link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Magnet {
    /// The v1 info hash from `xt=urn:btih:`.
    pub info_hash: InfoHash,
    /// Display name from `dn`, if any. Untrusted text, not sanitised.
    pub name: Option<String>,
    /// Tracker URLs from `tr`, in order, without duplicates.
    pub trackers: Vec<String>,
    /// Peer addresses from `x.pe` that parse as `ip:port`.
    pub peers: Vec<SocketAddr>,
}

/// Why a magnet link could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MagnetError {
    /// The URI is longer than [`MAGNET_URI_MAX`].
    TooLong(usize),
    /// The URI does not start with `magnet:?`.
    NotMagnet,
    /// A parameter has no `=`.
    MalformedParameter,
    /// A `%` is not followed by two hex digits.
    BadPercentEncoding,
    /// No `xt=urn:btih:` parameter.
    MissingInfoHash,
    /// Only a v2 info hash (`urn:btmh:`) was given, which is not supported.
    UnsupportedV2,
    /// The `btih` value is not 40 hex or 32 base32 characters.
    BadInfoHash,
    /// Two different `btih` hashes in one link.
    ConflictingInfoHash,
}

impl fmt::Display for MagnetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong(n) => write!(f, "magnet link is too long ({n} bytes)"),
            Self::NotMagnet => f.write_str("not a magnet link (expected `magnet:?`)"),
            Self::MalformedParameter => f.write_str("magnet parameter without `=`"),
            Self::BadPercentEncoding => f.write_str("bad percent encoding in magnet link"),
            Self::MissingInfoHash => f.write_str("magnet link has no `xt=urn:btih:` info hash"),
            Self::UnsupportedV2 => {
                f.write_str("magnet link has only a BitTorrent v2 hash, which is not supported")
            }
            Self::BadInfoHash => f.write_str("info hash must be 40 hex or 32 base32 characters"),
            Self::ConflictingInfoHash => f.write_str("magnet link has two different info hashes"),
        }
    }
}

impl std::error::Error for MagnetError {}

/// Parses a magnet URI.
pub fn parse(uri: &str) -> Result<Magnet, MagnetError> {
    if uri.len() > MAGNET_URI_MAX {
        return Err(MagnetError::TooLong(uri.len()));
    }
    let uri = uri.trim();
    let query = uri
        .get(..8)
        .filter(|p| p.eq_ignore_ascii_case("magnet:?"))
        .and_then(|_| uri.get(8..))
        .ok_or(MagnetError::NotMagnet)?;

    let mut info_hash: Option<InfoHash> = None;
    let mut saw_v2 = false;
    let mut name = None;
    let mut trackers: Vec<String> = Vec::new();
    let mut peers: Vec<SocketAddr> = Vec::new();

    for param in query.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = param
            .split_once('=')
            .ok_or(MagnetError::MalformedParameter)?;
        // `xt.1`, `tr.2` and so on are numbered forms of the same keys.
        let base = key.split_once('.').map_or(key, |(k, n)| {
            if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) {
                k
            } else {
                key
            }
        });
        match base {
            "xt" => {
                let value = decode_text(value, false)?;
                if let Some(hash) = strip_prefix_ci(&value, "urn:btih:") {
                    let hash = parse_btih(hash)?;
                    match info_hash {
                        Some(h) if h != hash => return Err(MagnetError::ConflictingInfoHash),
                        _ => info_hash = Some(hash),
                    }
                } else if strip_prefix_ci(&value, "urn:btmh:").is_some() {
                    saw_v2 = true;
                }
            }
            "dn" => {
                if name.is_none() {
                    name = Some(decode_text(value, true)?);
                }
            }
            "tr" => {
                let url = decode_text(value, false)?;
                let url = url.trim();
                if !url.is_empty()
                    && trackers.len() < MAGNET_TRACKERS_MAX
                    && !trackers.iter().any(|t| t == url)
                {
                    trackers.push(url.to_owned());
                }
            }
            "x.pe" => {
                let text = decode_text(value, false)?;
                if let Ok(addr) = text.trim().parse::<SocketAddr>()
                    && addr.port() != 0
                    && peers.len() < MAGNET_PEERS_MAX
                    && !peers.contains(&addr)
                {
                    peers.push(addr);
                }
            }
            _ => {}
        }
    }

    let info_hash = match info_hash {
        Some(h) => h,
        None if saw_v2 => return Err(MagnetError::UnsupportedV2),
        None => return Err(MagnetError::MissingInfoHash),
    };
    Ok(Magnet {
        info_hash,
        name,
        trackers,
        peers,
    })
}

impl Magnet {
    /// Builds a magnet URI: hex `xt`, then `dn`, `tr` and `x.pe`, percent encoded.
    pub fn to_uri(&self) -> String {
        let mut out = format!(
            "magnet:?xt=urn:btih:{}",
            hex_encode(self.info_hash.as_bytes())
        );
        if let Some(name) = &self.name {
            out.push_str("&dn=");
            percent_encode_into(name, &mut out);
        }
        for tr in &self.trackers {
            out.push_str("&tr=");
            percent_encode_into(tr, &mut out);
        }
        for peer in &self.peers {
            out.push_str("&x.pe=");
            percent_encode_into(&peer.to_string(), &mut out);
        }
        out
    }
}

/// Decodes `%XX` escapes. `+` is left as is. A `%` without two hex digits is an error.
pub fn percent_decode(s: &str) -> Result<Vec<u8>, MagnetError> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut iter = bytes.iter().copied();
    while let Some(b) = iter.next() {
        if b == b'%' {
            let hi = iter
                .next()
                .and_then(hex_val)
                .ok_or(MagnetError::BadPercentEncoding)?;
            let lo = iter
                .next()
                .and_then(hex_val)
                .ok_or(MagnetError::BadPercentEncoding)?;
            out.push(hi << 4 | lo);
        } else {
            out.push(b);
        }
    }
    Ok(out)
}

/// Percent decodes a value into text. With `plus_as_space`, `+` becomes a space
/// first (form encoding, used for `dn`). Invalid UTF-8 is replaced, not rejected.
fn decode_text(value: &str, plus_as_space: bool) -> Result<String, MagnetError> {
    let bytes = if plus_as_space {
        percent_decode(&value.replace('+', " "))?
    } else {
        percent_decode(value)?
    };
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        s.get(prefix.len()..)
    } else {
        None
    }
}

fn parse_btih(s: &str) -> Result<InfoHash, MagnetError> {
    match s.len() {
        40 => InfoHash::from_hex(s).ok_or(MagnetError::BadInfoHash),
        32 => base32_decode_20(s)
            .map(InfoHash)
            .ok_or(MagnetError::BadInfoHash),
        _ => Err(MagnetError::BadInfoHash),
    }
}

/// Decodes 32 RFC 4648 base32 characters (A to Z, 2 to 7, any case, no padding) into 20 bytes.
fn base32_decode_20(s: &str) -> Option<[u8; 20]> {
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 20];
    let mut acc: u64 = 0;
    let mut bits = 0u32;
    let mut pos = 0usize;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        acc = (acc << 5) | u64::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            *out.get_mut(pos)? = (acc >> bits) as u8;
            pos += 1;
            acc &= (1u64 << bits) - 1;
        }
    }
    // 32 characters carry exactly 160 bits, so nothing is left over.
    (pos == 20 && bits == 0).then_some(out)
}

fn percent_encode_into(s: &str, out: &mut String) {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b':' | b'/') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(
                *DIGITS.get(usize::from(b >> 4)).unwrap_or(&b'0'),
            ));
            out.push(char::from(
                *DIGITS.get(usize::from(b & 0x0f)).unwrap_or(&b'0'),
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::Rng;

    const HEX: &str = "c12fe1c06bba254a9dc9f519b335aa7c1367a88a";

    fn base32_encode(bytes: &[u8; 20]) -> String {
        const ALPHA: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut out = String::new();
        let mut acc: u64 = 0;
        let mut bits = 0;
        for &b in bytes {
            acc = (acc << 8) | u64::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(char::from(ALPHA[((acc >> bits) & 31) as usize]));
            }
        }
        out
    }

    #[test]
    fn hex_with_trackers() {
        let m = parse(&format!(
            "magnet:?xt=urn:btih:{HEX}&dn=Some+Name%20here&tr=http%3A%2F%2Ft.example%2Fannounce&tr=udp://u.example:80&tr=udp://u.example:80"
        ))
        .unwrap();
        assert_eq!(m.info_hash.to_hex(), HEX);
        assert_eq!(m.name.as_deref(), Some("Some Name here"));
        assert_eq!(
            m.trackers,
            vec![
                "http://t.example/announce".to_string(),
                "udp://u.example:80".into()
            ]
        );
        assert!(m.peers.is_empty());
    }

    #[test]
    fn upper_case_hex_and_scheme() {
        let m = parse(&format!("MAGNET:?xt=URN:BTIH:{}", HEX.to_uppercase())).unwrap();
        assert_eq!(m.info_hash.to_hex(), HEX);
        assert_eq!(m.name, None);
        assert!(m.trackers.is_empty());
    }

    #[test]
    fn base32_hash() {
        let hash = InfoHash::from_hex(HEX).unwrap();
        let b32 = base32_encode(hash.as_bytes());
        assert_eq!(b32.len(), 32);
        assert_eq!(
            parse(&format!("magnet:?xt=urn:btih:{b32}"))
                .unwrap()
                .info_hash,
            hash
        );
        let lower = b32.to_lowercase();
        assert_eq!(
            parse(&format!("magnet:?xt=urn:btih:{lower}"))
                .unwrap()
                .info_hash,
            hash
        );
        // Known vector: 20 zero bytes are 32 'A's.
        assert_eq!(base32_decode_20(&"A".repeat(32)), Some([0u8; 20]));
        assert_eq!(base32_decode_20(&"7".repeat(32)), Some([0xff; 20]));
    }

    #[test]
    fn peers_v4_v6_and_skips() {
        let m = parse(&format!(
            "magnet:?xt=urn:btih:{HEX}&x.pe=10.0.0.1:6881&x.pe=%5B%3A%3A1%5D%3A51413&x.pe=[2001:db8::2]:7000&x.pe=host.example:6881&x.pe=1.2.3.4:0&x.pe=10.0.0.1:6881"
        ))
        .unwrap();
        assert_eq!(
            m.peers,
            vec![
                "10.0.0.1:6881".parse::<SocketAddr>().unwrap(),
                "[::1]:51413".parse().unwrap(),
                "[2001:db8::2]:7000".parse().unwrap(),
            ]
        );
    }

    #[test]
    fn unknown_keys_numbered_keys_and_v2() {
        let m = parse(&format!(
            "magnet:?xt.1=urn:btih:{HEX}&xt.2=urn:btmh:1220abcd&xl=1234&ws=http://x&tr.1=http://a&&"
        ))
        .unwrap();
        assert_eq!(m.info_hash.to_hex(), HEX);
        assert_eq!(m.trackers, vec!["http://a".to_string()]);
        assert_eq!(
            parse("magnet:?xt=urn:btmh:1220abcd"),
            Err(MagnetError::UnsupportedV2)
        );
    }

    #[test]
    fn malformed() {
        let bad_hash = MagnetError::BadInfoHash;
        for (uri, err) in [
            ("http://example.com", MagnetError::NotMagnet),
            ("magnet:", MagnetError::NotMagnet),
            ("", MagnetError::NotMagnet),
            ("magnet:?", MagnetError::MissingInfoHash),
            ("magnet:?dn=x&tr=http://a", MagnetError::MissingInfoHash),
            ("magnet:?xt=urn:btih:abc", bad_hash.clone()),
            (
                "magnet:?xt=urn:btih:zz2fe1c06bba254a9dc9f519b335aa7c1367a88a",
                bad_hash.clone(),
            ),
            (
                "magnet:?xt=urn:btih:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA1",
                bad_hash.clone(),
            ),
            (
                "magnet:?xt=urn:btih:é2fe1c06bba254a9dc9f519b335aa7c1367a88",
                bad_hash,
            ),
            ("magnet:?xtfoo", MagnetError::MalformedParameter),
            ("magnet:?dn=%zz", MagnetError::BadPercentEncoding),
            ("magnet:?dn=%4", MagnetError::BadPercentEncoding),
        ] {
            assert_eq!(parse(uri), Err(err), "{uri}");
        }
        let other = "b".repeat(40);
        assert_eq!(
            parse(&format!("magnet:?xt=urn:btih:{HEX}&xt=urn:btih:{other}")),
            Err(MagnetError::ConflictingInfoHash)
        );
        let long = format!(
            "magnet:?xt=urn:btih:{HEX}&dn={}",
            "a".repeat(MAGNET_URI_MAX)
        );
        assert_eq!(parse(&long), Err(MagnetError::TooLong(long.len())));
    }

    #[test]
    fn tracker_cap() {
        let mut uri = format!("magnet:?xt=urn:btih:{HEX}");
        for i in 0..MAGNET_TRACKERS_MAX + 10 {
            uri.push_str(&format!("&tr=http://t{i}/a"));
        }
        assert_eq!(parse(&uri).unwrap().trackers.len(), MAGNET_TRACKERS_MAX);
    }

    #[test]
    fn percent_decode_basics() {
        assert_eq!(percent_decode("a%20b+c%2F").unwrap(), b"a b+c/".to_vec());
        assert_eq!(
            percent_decode("%e2%82%AC").unwrap(),
            "\u{20ac}".as_bytes().to_vec()
        );
        assert_eq!(percent_decode("%"), Err(MagnetError::BadPercentEncoding));
    }

    #[test]
    fn round_trip() {
        let mut rng = Rng::new(0x5eed_0003);
        for _ in 0..200 {
            let mut h = [0u8; 20];
            rng.fill(&mut h);
            let m = Magnet {
                info_hash: InfoHash(h),
                name: Some("name with spaces & + = % \u{e9}".into()),
                trackers: vec![
                    "http://t.example/a?x=1&y=2".into(),
                    "udp://u.example:80".into(),
                ],
                peers: vec!["1.2.3.4:5".parse().unwrap(), "[::1]:6881".parse().unwrap()],
            };
            assert_eq!(parse(&m.to_uri()).unwrap(), m);
            let b32 = base32_encode(&h);
            assert_eq!(base32_decode_20(&b32), Some(h));
        }
    }

    #[test]
    fn random_input_never_panics() {
        let mut rng = Rng::new(0x5eed_0004);
        const CHARS: &[u8] = b"magnet:?xt=urn:btih:&%+.peAZ27[]09afdntr";
        for _ in 0..5_000 {
            let len = rng.below(120) as usize;
            let s: String = (0..len)
                .map(|_| char::from(CHARS[rng.below(CHARS.len() as u64) as usize]))
                .collect();
            let _ = parse(&s);
            let _ = parse(&format!("magnet:?{s}"));
            let raw = rng.bytes(len);
            let _ = parse(&String::from_utf8_lossy(&raw));
        }
    }
}
