//! Pure: announce URL building, HTTP and UDP tracker packets, tier order.
//!
//! BEP 3 (announce), BEP 7 (`peers6`), BEP 12 (tiers), BEP 15 (UDP),
//! BEP 23 (compact peers). No IO: `client` sends what is built here.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

pub mod client;

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bencode::Value;

use crate::id::{InfoHash, PeerId};
use crate::limits;

/// Most peers kept from one announce response; the rest are dropped.
pub const PEERS_PER_RESPONSE_MAX: usize = 1000;
/// Longest tracker text (failure reason, warning) kept, in bytes before UTF-8 repair.
const TRACKER_TEXT_MAX: usize = 1024;

/// The `event` sent with an announce.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Event {
    /// A regular interval announce; the `event` key is omitted.
    #[default]
    None,
    /// First announce for this torrent.
    Started,
    /// The download just finished.
    Completed,
    /// The torrent is being stopped.
    Stopped,
}

impl Event {
    /// The HTTP query value, `None` for a regular announce.
    pub fn as_query(self) -> Option<&'static str> {
        match self {
            Event::None => None,
            Event::Started => Some("started"),
            Event::Completed => Some("completed"),
            Event::Stopped => Some("stopped"),
        }
    }

    /// The BEP 15 event code.
    pub fn udp_code(self) -> u32 {
        match self {
            Event::None => 0,
            Event::Completed => 1,
            Event::Started => 2,
            Event::Stopped => 3,
        }
    }
}

/// What we tell a tracker in one announce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnounceRequest {
    /// Torrent being announced.
    pub info_hash: InfoHash,
    /// Our peer id.
    pub peer_id: PeerId,
    /// Our listen port.
    pub port: u16,
    /// Bytes uploaded since `started`.
    pub uploaded: u64,
    /// Bytes downloaded since `started`.
    pub downloaded: u64,
    /// Bytes still missing.
    pub left: u64,
    /// Event, `Event::None` for a regular announce.
    pub event: Event,
    /// Peers wanted.
    pub numwant: u32,
    /// Random key that identifies us across IP changes.
    pub key: u32,
}

/// What a tracker answered.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AnnounceResponse {
    /// Seconds until the next regular announce.
    pub interval_secs: u32,
    /// Seconds the tracker wants at least between announces.
    pub min_interval_secs: Option<u32>,
    /// Peers, IPv4 and IPv6, deduplicated, capped at [`PEERS_PER_RESPONSE_MAX`].
    pub peers: Vec<SocketAddr>,
    /// Seeders (`complete`).
    pub seeders: Option<u32>,
    /// Leechers (`incomplete`).
    pub leechers: Option<u32>,
    /// `warning message`, raw tracker text (clean it before display).
    pub warning: Option<String>,
}

/// Tracker transport, from the URL scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TrackerKind {
    /// `http://`
    Http,
    /// `https://`
    Https,
    /// `udp://` (BEP 15)
    Udp,
}

/// Everything that can go wrong talking to a tracker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrackerError {
    /// The tracker refused: `failure reason` (HTTP) or an error packet (UDP). Raw text.
    Failure(String),
    /// The response body is not valid bencode.
    Bencode(bencode::Error),
    /// The response is well formed but a field is missing or wrong; names the field.
    Invalid(&'static str),
    /// The response is larger than allowed.
    TooLarge,
    /// A UDP packet shorter than its layout.
    ShortPacket,
    /// A UDP packet for another transaction.
    TransactionMismatch,
    /// The URL is not a tracker URL we can use.
    UnsupportedUrl(String),
    /// Transport failure (connect, TLS, HTTP status, DNS); text from the lower layer.
    Network(String),
    /// No answer in time.
    Timeout,
    /// This tracker kind is switched off by configuration; says why.
    Disabled(&'static str),
}

impl fmt::Display for TrackerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TrackerError::Failure(t) => write!(f, "tracker failure: {t}"),
            TrackerError::Bencode(e) => write!(f, "tracker response: {e}"),
            TrackerError::Invalid(field) => write!(f, "tracker response: bad or missing {field}"),
            TrackerError::TooLarge => f.write_str("tracker response too large"),
            TrackerError::ShortPacket => f.write_str("tracker packet too short"),
            TrackerError::TransactionMismatch => {
                f.write_str("tracker packet for another transaction")
            }
            TrackerError::UnsupportedUrl(u) => write!(f, "unsupported tracker url: {u}"),
            TrackerError::Network(e) => write!(f, "tracker network error: {e}"),
            TrackerError::Timeout => f.write_str("tracker timed out"),
            TrackerError::Disabled(why) => write!(f, "tracker skipped: {why}"),
        }
    }
}

impl std::error::Error for TrackerError {}

impl From<bencode::Error> for TrackerError {
    fn from(e: bencode::Error) -> Self {
        TrackerError::Bencode(e)
    }
}

/// The tracker kind for a URL, by its scheme (case insensitive). `None` for anything else.
pub fn tracker_kind(url: &str) -> Option<TrackerKind> {
    let (scheme, rest) = url.split_once("://")?;
    if rest.is_empty() {
        return None;
    }
    if scheme.eq_ignore_ascii_case("https") {
        Some(TrackerKind::Https)
    } else if scheme.eq_ignore_ascii_case("http") {
        Some(TrackerKind::Http)
    } else if scheme.eq_ignore_ascii_case("udp") {
        Some(TrackerKind::Udp)
    } else {
        None
    }
}

/// Orders announce tiers for use: HTTPS first within each tier (otherwise the
/// original order), drops unknown schemes, HTTP and UDP when `https_only`, UDP
/// when not `allow_udp`, duplicates, and tiers left empty.
pub fn order_tiers(tiers: &[Vec<String>], https_only: bool, allow_udp: bool) -> Vec<Vec<String>> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for tier in tiers {
        let mut https = Vec::new();
        let mut rest = Vec::new();
        for url in tier {
            let url = url.trim();
            let allowed = match tracker_kind(url) {
                Some(TrackerKind::Https) => true,
                Some(TrackerKind::Http) => !https_only,
                Some(TrackerKind::Udp) => !https_only && allow_udp,
                None => false,
            };
            if !allowed || !seen.insert(url.to_string()) {
                continue;
            }
            if tracker_kind(url) == Some(TrackerKind::Https) {
                https.push(url.to_string());
            } else {
                rest.push(url.to_string());
            }
        }
        https.extend(rest);
        if !https.is_empty() {
            out.push(https);
        }
    }
    out
}

/// Percent encodes every byte outside the RFC 3986 unreserved set, upper case hex.
pub fn percent_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut s = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            s.push(char::from(b));
        } else {
            s.push('%');
            for nibble in [b >> 4, b & 0x0f] {
                if let Some(&h) = HEX.get(usize::from(nibble)) {
                    s.push(char::from(h));
                }
            }
        }
    }
    s
}

/// Builds the HTTP announce URL: the base (fragment dropped, its query kept) plus
/// `info_hash`, `peer_id`, `port`, `uploaded`, `downloaded`, `left`, `compact=1`,
/// `numwant`, `key` (8 hex digits) and `event` unless it is `Event::None`.
pub fn build_announce_url(base: &str, req: &AnnounceRequest) -> String {
    let base = base.split_once('#').map_or(base, |(b, _)| b);
    let mut url = String::with_capacity(base.len() + 256);
    url.push_str(base);
    if !base.contains('?') {
        url.push('?');
    } else if !base.ends_with('?') && !base.ends_with('&') {
        url.push('&');
    }
    url.push_str("info_hash=");
    url.push_str(&percent_encode(req.info_hash.as_bytes()));
    url.push_str("&peer_id=");
    url.push_str(&percent_encode(req.peer_id.as_bytes()));
    url.push_str(&format!(
        "&port={}&uploaded={}&downloaded={}&left={}&compact=1&numwant={}&key={:08X}",
        req.port, req.uploaded, req.downloaded, req.left, req.numwant, req.key
    ));
    if let Some(event) = req.event.as_query() {
        url.push_str("&event=");
        url.push_str(event);
    }
    url
}

/// Parses a bencoded HTTP announce response (BEP 3, 7, 23). A `failure reason`
/// becomes [`TrackerError::Failure`]. One trailing junk tail after the dictionary
/// is tolerated, as some trackers append a newline.
pub fn parse_announce_response(body: &[u8]) -> Result<AnnounceResponse, TrackerError> {
    if body.len() > limits::TRACKER_BODY_MAX {
        return Err(TrackerError::TooLarge);
    }
    let (root, _) = bencode::decode_prefix(body)?;
    let dict = root.as_dict().ok_or(TrackerError::Invalid("dictionary"))?;
    if let Some(reason) = dict.get(b"failure reason".as_slice()) {
        let text = reason
            .as_bytes()
            .ok_or(TrackerError::Invalid("failure reason"))?;
        return Err(TrackerError::Failure(tracker_text(text)));
    }
    let interval = root
        .get(b"interval")
        .ok_or(TrackerError::Invalid("interval"))
        .and_then(|v| to_u32(v).ok_or(TrackerError::Invalid("interval")))?;
    let min_interval = optional_u32(&root, "min interval")?;
    let seeders = optional_u32(&root, "complete")?;
    let leechers = optional_u32(&root, "incomplete")?;
    let warning = match root.get(b"warning message") {
        Some(v) => Some(tracker_text(
            v.as_bytes()
                .ok_or(TrackerError::Invalid("warning message"))?,
        )),
        None => None,
    };

    let mut peers = PeerSet::default();
    match root.get(b"peers") {
        Some(Value::Bytes(b)) => peers.compact_v4(b)?,
        Some(Value::List(items)) => {
            for item in items {
                if let Some(addr) = dict_peer(item) {
                    peers.push(addr);
                }
            }
        }
        Some(_) => return Err(TrackerError::Invalid("peers")),
        None => {}
    }
    match root.get(b"peers6") {
        Some(Value::Bytes(b)) => peers.compact_v6(b)?,
        Some(_) => return Err(TrackerError::Invalid("peers6")),
        None => {}
    }

    Ok(AnnounceResponse {
        interval_secs: interval,
        min_interval_secs: min_interval,
        peers: peers.list,
        seeders,
        leechers,
        warning,
    })
}

/// Parses BEP 23 compact IPv4 peers (6 bytes each). Port 0 entries are skipped.
pub fn parse_compact_v4(bytes: &[u8]) -> Result<Vec<SocketAddr>, TrackerError> {
    let mut set = PeerSet::default();
    set.compact_v4(bytes)?;
    Ok(set.list)
}

/// Parses BEP 7 compact IPv6 peers (18 bytes each). Port 0 entries are skipped.
pub fn parse_compact_v6(bytes: &[u8]) -> Result<Vec<SocketAddr>, TrackerError> {
    let mut set = PeerSet::default();
    set.compact_v6(bytes)?;
    Ok(set.list)
}

/// Deduplicating, capped peer collector.
#[derive(Default)]
struct PeerSet {
    seen: BTreeSet<SocketAddr>,
    list: Vec<SocketAddr>,
}

impl PeerSet {
    fn push(&mut self, addr: SocketAddr) {
        if addr.port() == 0 || addr.ip().is_unspecified() {
            return;
        }
        if self.list.len() < PEERS_PER_RESPONSE_MAX && self.seen.insert(addr) {
            self.list.push(addr);
        }
    }

    fn compact_v4(&mut self, bytes: &[u8]) -> Result<(), TrackerError> {
        if !bytes.len().is_multiple_of(6) {
            return Err(TrackerError::Invalid("peers"));
        }
        for chunk in bytes.chunks_exact(6) {
            if let Ok(arr) = <[u8; 6]>::try_from(chunk) {
                let [a, b, c, d, p1, p2] = arr;
                let ip = Ipv4Addr::new(a, b, c, d);
                self.push(SocketAddr::new(
                    IpAddr::V4(ip),
                    u16::from_be_bytes([p1, p2]),
                ));
            }
        }
        Ok(())
    }

    fn compact_v6(&mut self, bytes: &[u8]) -> Result<(), TrackerError> {
        if !bytes.len().is_multiple_of(18) {
            return Err(TrackerError::Invalid("peers6"));
        }
        for chunk in bytes.chunks_exact(18) {
            let (ip, port) = chunk.split_at(16);
            if let (Ok(ip), Ok(port)) = (<[u8; 16]>::try_from(ip), <[u8; 2]>::try_from(port)) {
                let ip = Ipv6Addr::from(ip);
                self.push(SocketAddr::new(IpAddr::V6(ip), u16::from_be_bytes(port)));
            }
        }
        Ok(())
    }
}

/// One entry of the original dictionary peer list. Hostnames and bad entries are skipped.
fn dict_peer(item: &Value) -> Option<SocketAddr> {
    let ip: IpAddr = item.get(b"ip")?.as_str()?.trim().parse().ok()?;
    let port = u16::try_from(item.get(b"port")?.as_int()?).ok()?;
    Some(SocketAddr::new(ip, port))
}

fn to_u32(v: &Value) -> Option<u32> {
    u32::try_from(v.as_int()?).ok()
}

/// An optional non negative integer field. Negative or huge values are treated as absent.
fn optional_u32(root: &Value, key: &'static str) -> Result<Option<u32>, TrackerError> {
    match root.get(key.as_bytes()) {
        None => Ok(None),
        Some(Value::Int(n)) => Ok(u32::try_from(*n).ok()),
        Some(_) => Err(TrackerError::Invalid(key)),
    }
}

/// Tracker supplied text, length capped and repaired to UTF-8.
fn tracker_text(bytes: &[u8]) -> String {
    let cut = bytes.get(..TRACKER_TEXT_MAX).unwrap_or(bytes);
    String::from_utf8_lossy(cut).into_owned()
}

/// BEP 15 UDP tracker packets. Big endian throughout.
pub mod udp {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::time::Duration;

    use super::{AnnounceRequest, AnnounceResponse, PeerSet, TrackerError, tracker_text};

    /// Magic constant that opens a connect request.
    pub const PROTOCOL_ID: u64 = 0x0417_2710_1980;
    /// Action: connect.
    pub const ACTION_CONNECT: u32 = 0;
    /// Action: announce.
    pub const ACTION_ANNOUNCE: u32 = 1;
    /// Action: error.
    pub const ACTION_ERROR: u32 = 3;
    /// Size of an announce request.
    pub const ANNOUNCE_REQUEST_LEN: usize = 98;
    /// How long a connection id stays valid.
    pub const CONNECTION_ID_TTL: Duration = Duration::from_secs(60);
    /// First retry timeout; doubles per attempt.
    pub const RETRY_BASE: Duration = Duration::from_secs(15);
    /// Largest retry exponent (BEP 15: n stops at 8).
    pub const RETRY_MAX_EXPONENT: u32 = 8;
    /// Largest UDP tracker packet we read.
    pub const PACKET_MAX: usize = 2048;

    /// Connect request: protocol id, action 0, transaction id.
    pub fn connect_request(tid: u32) -> [u8; 16] {
        let mut out = [0u8; 16];
        let (a, rest) = out.split_at_mut(8);
        let (b, c) = rest.split_at_mut(4);
        a.copy_from_slice(&PROTOCOL_ID.to_be_bytes());
        b.copy_from_slice(&ACTION_CONNECT.to_be_bytes());
        c.copy_from_slice(&tid.to_be_bytes());
        out
    }

    /// Reads the action and transaction id of any reply. Short packets fail.
    pub fn header(buf: &[u8]) -> Result<(u32, u32), TrackerError> {
        Ok((be_u32(buf, 0)?, be_u32(buf, 4)?))
    }

    /// Checks action and transaction id; turns an error packet into `Failure`.
    fn check(buf: &[u8], tid: u32, want: u32) -> Result<(), TrackerError> {
        let (action, got) = header(buf)?;
        if got != tid {
            return Err(TrackerError::TransactionMismatch);
        }
        if action == ACTION_ERROR {
            let text = buf.get(8..).unwrap_or_default();
            return Err(TrackerError::Failure(tracker_text(text)));
        }
        if action != want {
            return Err(TrackerError::Invalid("action"));
        }
        Ok(())
    }

    /// Parses a connect response and returns the connection id.
    pub fn parse_connect_response(buf: &[u8], tid: u32) -> Result<u64, TrackerError> {
        check(buf, tid, ACTION_CONNECT)?;
        be_u64(buf, 8)
    }

    /// Announce request (98 bytes). IP is 0 (use the sender's address).
    pub fn announce_request(conn_id: u64, tid: u32, req: &AnnounceRequest) -> Vec<u8> {
        let mut out = Vec::with_capacity(ANNOUNCE_REQUEST_LEN);
        out.extend_from_slice(&conn_id.to_be_bytes());
        out.extend_from_slice(&ACTION_ANNOUNCE.to_be_bytes());
        out.extend_from_slice(&tid.to_be_bytes());
        out.extend_from_slice(req.info_hash.as_bytes());
        out.extend_from_slice(req.peer_id.as_bytes());
        out.extend_from_slice(&req.downloaded.to_be_bytes());
        out.extend_from_slice(&req.left.to_be_bytes());
        out.extend_from_slice(&req.uploaded.to_be_bytes());
        out.extend_from_slice(&req.event.udp_code().to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&req.key.to_be_bytes());
        out.extend_from_slice(&req.numwant.to_be_bytes());
        out.extend_from_slice(&req.port.to_be_bytes());
        out
    }

    /// Parses an announce response with IPv4 peers (6 bytes each).
    pub fn parse_announce_response(buf: &[u8], tid: u32) -> Result<AnnounceResponse, TrackerError> {
        parse_announce_response_family(buf, tid, false)
    }

    /// Parses an announce response; `ipv6` peers (18 bytes each) when the tracker
    /// was reached over IPv6, as BEP 15 specifies.
    pub fn parse_announce_response_family(
        buf: &[u8],
        tid: u32,
        ipv6: bool,
    ) -> Result<AnnounceResponse, TrackerError> {
        if buf.len() > PACKET_MAX {
            return Err(TrackerError::TooLarge);
        }
        check(buf, tid, ACTION_ANNOUNCE)?;
        let interval = be_u32(buf, 8)?;
        let leechers = be_u32(buf, 12)?;
        let seeders = be_u32(buf, 16)?;
        let rest = buf.get(20..).unwrap_or_default();
        let mut peers = PeerSet::default();
        let entry = if ipv6 { 18 } else { 6 };
        // A trailing partial entry is ignored rather than failing the whole reply.
        for chunk in rest.chunks_exact(entry) {
            let (ip_bytes, port_bytes) = chunk.split_at(entry - 2);
            let Ok(port) = <[u8; 2]>::try_from(port_bytes) else {
                continue;
            };
            let ip = if ipv6 {
                let Ok(b) = <[u8; 16]>::try_from(ip_bytes) else {
                    continue;
                };
                IpAddr::V6(Ipv6Addr::from(b))
            } else {
                let Ok(b) = <[u8; 4]>::try_from(ip_bytes) else {
                    continue;
                };
                IpAddr::V4(Ipv4Addr::from(b))
            };
            peers.push(SocketAddr::new(ip, u16::from_be_bytes(port)));
        }
        Ok(AnnounceResponse {
            interval_secs: interval,
            min_interval_secs: None,
            peers: peers.list,
            seeders: Some(seeders),
            leechers: Some(leechers),
            warning: None,
        })
    }

    /// BEP 15 retry timeout for attempt `attempt` (0 based): 15 s times 2^n, n capped at 8.
    pub fn retry_timeout(attempt: u32) -> Duration {
        retry_timeout_from(RETRY_BASE, attempt)
    }

    /// Same schedule with another first timeout (tests use a short one).
    pub fn retry_timeout_from(base: Duration, attempt: u32) -> Duration {
        base.saturating_mul(1u32 << attempt.min(RETRY_MAX_EXPONENT))
    }

    fn be_u32(buf: &[u8], at: usize) -> Result<u32, TrackerError> {
        let end = at.checked_add(4).ok_or(TrackerError::ShortPacket)?;
        let b = buf.get(at..end).ok_or(TrackerError::ShortPacket)?;
        <[u8; 4]>::try_from(b)
            .map(u32::from_be_bytes)
            .map_err(|_| TrackerError::ShortPacket)
    }

    fn be_u64(buf: &[u8], at: usize) -> Result<u64, TrackerError> {
        let end = at.checked_add(8).ok_or(TrackerError::ShortPacket)?;
        let b = buf.get(at..end).ok_or(TrackerError::ShortPacket)?;
        <[u8; 8]>::try_from(b)
            .map(u64::from_be_bytes)
            .map_err(|_| TrackerError::ShortPacket)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::Rng;

    fn request(event: Event) -> AnnounceRequest {
        let mut hash = [0u8; 20];
        for (i, b) in hash.iter_mut().enumerate() {
            *b = i as u8 * 13;
        }
        AnnounceRequest {
            info_hash: InfoHash(hash),
            peer_id: PeerId(*b"-WP0001-ab c~/%\x00\xff.ZQ"),
            port: 6881,
            uploaded: 1,
            downloaded: 2,
            left: 300,
            event,
            numwant: 50,
            key: 0xdead_beef,
        }
    }

    #[test]
    fn percent_encoding_unreserved_only() {
        assert_eq!(percent_encode(b"aZ09-._~"), "aZ09-._~");
        assert_eq!(
            percent_encode(b" /%?&=+\x00\xff"),
            "%20%2F%25%3F%26%3D%2B%00%FF"
        );
        // Bytes 0..=255 all round trip through a simple decoder.
        let all: Vec<u8> = (0..=255).collect();
        let enc = percent_encode(&all);
        let mut dec = Vec::new();
        let mut it = enc.bytes();
        while let Some(c) = it.next() {
            if c == b'%' {
                let hi = it.next().unwrap();
                let lo = it.next().unwrap();
                let s = [hi, lo];
                dec.push(u8::from_str_radix(std::str::from_utf8(&s).unwrap(), 16).unwrap());
            } else {
                dec.push(c);
            }
        }
        assert_eq!(dec, all);
    }

    #[test]
    fn announce_url_hand_checked() {
        let url = build_announce_url("http://t.example/announce", &request(Event::Started));
        assert_eq!(
            url,
            "http://t.example/announce?info_hash=%00%0D%1A%274AN%5Bhu%82%8F%9C%A9%B6%C3%D0%DD%EA%F7\
             &peer_id=-WP0001-ab%20c~%2F%25%00%FF.ZQ\
             &port=6881&uploaded=1&downloaded=2&left=300&compact=1&numwant=50&key=DEADBEEF&event=started"
        );
    }

    #[test]
    fn announce_url_event_omitted_and_existing_query() {
        let req = request(Event::None);
        let url = build_announce_url("https://t.example/a?passkey=x#frag", &req);
        assert!(url.starts_with("https://t.example/a?passkey=x&info_hash=%00"));
        assert!(!url.contains("event="));
        assert!(!url.contains('#'));
        let url = build_announce_url("http://t/a?", &req);
        assert!(url.starts_with("http://t/a?info_hash="));
        let url = build_announce_url("http://t/a?k=v&", &req);
        assert!(url.starts_with("http://t/a?k=v&info_hash="));
        assert!(
            build_announce_url("http://t/a", &request(Event::Stopped)).ends_with("&event=stopped")
        );
        assert!(
            build_announce_url("http://t/a", &request(Event::Completed))
                .ends_with("&event=completed")
        );
    }

    #[test]
    fn kinds_and_tiers() {
        assert_eq!(tracker_kind("HTTPS://x/a"), Some(TrackerKind::Https));
        assert_eq!(tracker_kind("http://x/a"), Some(TrackerKind::Http));
        assert_eq!(tracker_kind("udp://x:1"), Some(TrackerKind::Udp));
        assert_eq!(tracker_kind("wss://x"), None);
        assert_eq!(tracker_kind("http://"), None);
        assert_eq!(tracker_kind("nonsense"), None);

        let tiers = vec![
            vec![
                "udp://u:1".to_string(),
                "http://h/a".to_string(),
                "https://s/a".to_string(),
                "wss://w".to_string(),
            ],
            vec!["http://h/a".to_string()],
            vec!["udp://u2:1".to_string(), "https://s2/a".to_string()],
        ];
        assert_eq!(
            order_tiers(&tiers, false, true),
            vec![
                vec!["https://s/a", "udp://u:1", "http://h/a"],
                vec!["https://s2/a", "udp://u2:1"],
            ]
        );
        assert_eq!(
            order_tiers(&tiers, false, false),
            vec![vec!["https://s/a", "http://h/a"], vec!["https://s2/a"]]
        );
        assert_eq!(
            order_tiers(&tiers, true, true),
            vec![vec!["https://s/a"], vec!["https://s2/a"]]
        );
        assert!(order_tiers(&[vec!["udp://x:1".to_string()]], true, true).is_empty());
    }

    #[test]
    fn bep23_compact_response() {
        // BEP 23 layout: peers is a string of 6 byte entries.
        let body = b"d8:completei5e10:incompletei3e8:intervali1800e12:min intervali900e5:peers12:\x0a\x00\x00\x01\x1a\xe1\x7f\x00\x00\x01\x00\x50e";
        let r = parse_announce_response(body).unwrap();
        assert_eq!(r.interval_secs, 1800);
        assert_eq!(r.min_interval_secs, Some(900));
        assert_eq!(r.seeders, Some(5));
        assert_eq!(r.leechers, Some(3));
        assert_eq!(
            r.peers,
            vec![
                "10.0.0.1:6881".parse().unwrap(),
                "127.0.0.1:80".parse().unwrap()
            ]
        );
        assert_eq!(r.warning, None);
    }

    #[test]
    fn peers6_and_dictionary_list() {
        let mut p6 = vec![0u8; 16];
        p6[0] = 0x20;
        p6[1] = 0x01;
        p6[15] = 1;
        p6.extend_from_slice(&6881u16.to_be_bytes());
        let v = Value::dict([
            ("interval", Value::from(60)),
            (
                "peers",
                Value::from(vec![
                    Value::dict([
                        ("ip", Value::from("192.168.1.2")),
                        ("peer id", Value::from(vec![1u8; 20])),
                        ("port", Value::from(51413)),
                    ]),
                    Value::dict([("ip", Value::from("::1")), ("port", Value::from(1))]),
                    Value::dict([
                        ("ip", Value::from("host.example")),
                        ("port", Value::from(1)),
                    ]),
                    Value::dict([("ip", Value::from("1.2.3.4")), ("port", Value::from(70000))]),
                ]),
            ),
            ("peers6", Value::from(p6)),
        ]);
        let r = parse_announce_response(&bencode::encode(&v)).unwrap();
        assert_eq!(
            r.peers,
            vec![
                "192.168.1.2:51413".parse().unwrap(),
                "[::1]:1".parse().unwrap(),
                "[2001::1]:6881".parse().unwrap(),
            ]
        );
    }

    #[test]
    fn failure_and_warning() {
        let r = parse_announce_response(b"d14:failure reason17:torrent not founde");
        assert_eq!(r, Err(TrackerError::Failure("torrent not found".into())));
        let r = parse_announce_response(b"d8:intervali30e5:peers0:15:warning message9:slow downe")
            .unwrap();
        assert_eq!(r.warning.as_deref(), Some("slow down"));
        assert!(r.peers.is_empty());
    }

    #[test]
    fn bad_responses() {
        assert!(matches!(
            parse_announce_response(b""),
            Err(TrackerError::Bencode(_))
        ));
        assert_eq!(
            parse_announce_response(b"le"),
            Err(TrackerError::Invalid("dictionary"))
        );
        assert_eq!(
            parse_announce_response(b"d5:peers0:e"),
            Err(TrackerError::Invalid("interval"))
        );
        assert_eq!(
            parse_announce_response(b"d8:intervali-1ee"),
            Err(TrackerError::Invalid("interval"))
        );
        assert_eq!(
            parse_announce_response(b"d8:intervali1e5:peers5:abcdee"),
            Err(TrackerError::Invalid("peers"))
        );
        // Trailing newline after the dict is tolerated.
        assert!(parse_announce_response(b"d8:intervali1ee\n").is_ok());
        let big = vec![b'x'; limits::TRACKER_BODY_MAX + 1];
        assert_eq!(parse_announce_response(&big), Err(TrackerError::TooLarge));
    }

    #[test]
    fn peer_cap_and_dedup() {
        let mut compact = Vec::new();
        for i in 0..(PEERS_PER_RESPONSE_MAX as u32 + 50) {
            compact.extend_from_slice(&(0x0a00_0000 + i).to_be_bytes());
            compact.extend_from_slice(&1000u16.to_be_bytes());
        }
        compact.extend_from_slice(&[10, 0, 0, 0, 0x03, 0xe8]); // duplicate of the first
        compact.extend_from_slice(&[10, 0, 0, 9, 0, 0]); // port 0
        let peers = parse_compact_v4(&compact).unwrap();
        assert_eq!(peers.len(), PEERS_PER_RESPONSE_MAX);
        assert!(parse_compact_v6(&[0; 17]).is_err());
    }

    #[test]
    fn response_round_trip() {
        let mut rng = Rng::new(23);
        for _ in 0..200 {
            let n = rng.below(20) as usize;
            let mut compact = Vec::new();
            let mut expected = Vec::new();
            for _ in 0..n {
                let mut b = [0u8; 6];
                rng.fill(&mut b);
                b[0] = b[0].max(1);
                b[5] = b[5].max(1);
                let addr = SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])),
                    u16::from_be_bytes([b[4], b[5]]),
                );
                if !expected.contains(&addr) {
                    expected.push(addr);
                }
                compact.extend_from_slice(&b);
            }
            let interval = rng.below(100_000) as i64;
            let v = Value::dict([
                ("interval", Value::from(interval)),
                ("complete", Value::from(rng.below(1000) as i64)),
                ("peers", Value::from(compact)),
            ]);
            let r = parse_announce_response(&bencode::encode(&v)).unwrap();
            assert_eq!(r.interval_secs as i64, interval);
            assert_eq!(r.peers, expected);
        }
    }

    #[test]
    fn random_bytes_never_panic() {
        let mut rng = Rng::new(0x7ac4);
        for i in 0..20_000 {
            let len = rng.below(200) as usize;
            let mut buf = rng.bytes(len);
            if i % 2 == 0 && !buf.is_empty() {
                buf[0] = b'd';
            }
            let _ = parse_announce_response(&buf);
            let tid = rng.next_u64() as u32;
            let _ = udp::parse_connect_response(&buf, tid);
            let _ = udp::parse_announce_response(&buf, tid);
            let _ = udp::parse_announce_response_family(&buf, tid, true);
            let _ = parse_compact_v4(&buf);
            let _ = parse_compact_v6(&buf);
        }
    }

    #[test]
    fn udp_connect_packets_byte_for_byte() {
        assert_eq!(
            udp::connect_request(0x0102_0304),
            [
                0x00, 0x00, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80, 0, 0, 0, 0, 1, 2, 3, 4
            ]
        );
        let reply = [
            0, 0, 0, 0, 1, 2, 3, 4, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22,
        ];
        assert_eq!(
            udp::parse_connect_response(&reply, 0x0102_0304),
            Ok(0xaabb_ccdd_eeff_1122)
        );
        assert_eq!(
            udp::parse_connect_response(&reply, 9),
            Err(TrackerError::TransactionMismatch)
        );
        assert_eq!(
            udp::parse_connect_response(&reply[..15], 0x0102_0304),
            Err(TrackerError::ShortPacket)
        );
        assert_eq!(
            udp::parse_connect_response(&reply[..7], 1),
            Err(TrackerError::ShortPacket)
        );
        let mut wrong = reply;
        wrong[3] = 1;
        assert_eq!(
            udp::parse_connect_response(&wrong, 0x0102_0304),
            Err(TrackerError::Invalid("action"))
        );
    }

    #[test]
    fn udp_announce_packets_byte_for_byte() {
        let req = request(Event::Started);
        let p = udp::announce_request(0x1122_3344_5566_7788, 7, &req);
        let mut want = Vec::new();
        want.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
        want.extend_from_slice(&[0, 0, 0, 1]);
        want.extend_from_slice(&[0, 0, 0, 7]);
        want.extend_from_slice(req.info_hash.as_bytes());
        want.extend_from_slice(req.peer_id.as_bytes());
        want.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 2]); // downloaded
        want.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0x01, 0x2c]); // left 300
        want.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]); // uploaded
        want.extend_from_slice(&[0, 0, 0, 2]); // started
        want.extend_from_slice(&[0, 0, 0, 0]); // ip
        want.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]); // key
        want.extend_from_slice(&[0, 0, 0, 50]); // num_want
        want.extend_from_slice(&[0x1a, 0xe1]); // port 6881
        assert_eq!(p, want);
        assert_eq!(p.len(), udp::ANNOUNCE_REQUEST_LEN);
        assert_eq!(Event::None.udp_code(), 0);
        assert_eq!(Event::Completed.udp_code(), 1);
        assert_eq!(Event::Stopped.udp_code(), 3);

        let mut reply = vec![0, 0, 0, 1, 0, 0, 0, 7];
        reply.extend_from_slice(&1800u32.to_be_bytes());
        reply.extend_from_slice(&4u32.to_be_bytes());
        reply.extend_from_slice(&9u32.to_be_bytes());
        reply.extend_from_slice(&[1, 2, 3, 4, 0x1a, 0xe1, 5, 6, 7, 8, 0, 1, 9]);
        let r = udp::parse_announce_response(&reply, 7).unwrap();
        assert_eq!(r.interval_secs, 1800);
        assert_eq!(r.leechers, Some(4));
        assert_eq!(r.seeders, Some(9));
        assert_eq!(
            r.peers,
            vec![
                "1.2.3.4:6881".parse().unwrap(),
                "5.6.7.8:1".parse().unwrap()
            ]
        );
        assert_eq!(
            udp::parse_announce_response(&reply[..19], 7),
            Err(TrackerError::ShortPacket)
        );

        let mut v6 = vec![0, 0, 0, 1, 0, 0, 0, 7];
        v6.extend_from_slice(&[0; 12]);
        let mut ip = [0u8; 16];
        ip[15] = 1;
        v6.extend_from_slice(&ip);
        v6.extend_from_slice(&[0, 80]);
        let r = udp::parse_announce_response_family(&v6, 7, true).unwrap();
        assert_eq!(r.peers, vec!["[::1]:80".parse().unwrap()]);
    }

    #[test]
    fn udp_error_packet() {
        let mut e = vec![0, 0, 0, 3, 0, 0, 0, 7];
        e.extend_from_slice(b"unregistered torrent");
        let want = Err(TrackerError::Failure("unregistered torrent".into()));
        assert_eq!(udp::parse_announce_response(&e, 7), want);
        assert_eq!(
            udp::parse_connect_response(&e, 7).map(|_| ()),
            Err(TrackerError::Failure("unregistered torrent".into()))
        );
        assert_eq!(
            udp::parse_announce_response(&e, 8),
            Err(TrackerError::TransactionMismatch)
        );
    }

    #[test]
    fn udp_retry_schedule() {
        use std::time::Duration;
        assert_eq!(udp::retry_timeout(0), Duration::from_secs(15));
        assert_eq!(udp::retry_timeout(1), Duration::from_secs(30));
        assert_eq!(udp::retry_timeout(3), Duration::from_secs(120));
        assert_eq!(udp::retry_timeout(8), Duration::from_secs(3840));
        assert_eq!(udp::retry_timeout(50), Duration::from_secs(3840));
        assert_eq!(udp::CONNECTION_ID_TTL, Duration::from_secs(60));
    }
}
