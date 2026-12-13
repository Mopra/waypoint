//! Pure: KRPC messages, routing table, tokens, iterative lookup (BEP 5).
//!
//! IPv4 only. Nothing here touches a socket, a clock or a random source: the
//! edge in [`node`] passes time in as `now_ms` and randomness in as bytes.
//!
//! Sections, in order: constants, errors, node ids, compact encodings, KRPC
//! messages, routing table, tokens, peer store, rate limiter, iterative lookup,
//! saved state.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

pub mod node;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};

use bencode::Value;
use sha1::{Digest, Sha1};

use crate::id::{InfoHash, hex_encode};
use crate::limits::DHT_DATAGRAM_MAX;

// Constants

/// Nodes per bucket, and the size of a lookup's result set.
pub const K: usize = 8;
/// Queries a lookup keeps in flight at once.
pub const ALPHA: usize = 3;
/// Buckets in the routing table, one per bit of distance.
pub const BUCKETS: usize = 160;
/// Length of a node id.
pub const ID_LEN: usize = 20;
/// Length of one compact node info entry: id, IPv4 address, port.
pub const COMPACT_NODE_LEN: usize = 26;
/// Length of one compact peer info entry: IPv4 address, port.
pub const COMPACT_PEER_LEN: usize = 6;
/// A node is good if it answered us within this window.
pub const GOOD_WINDOW_MS: u64 = 15 * 60 * 1000;
/// Failed queries in a row after which a node is bad.
pub const BAD_FAILS: u32 = 2;
/// A bucket untouched for this long gets refreshed.
pub const REFRESH_MS: u64 = 15 * 60 * 1000;
/// A questionable node is pinged at most this often.
pub const PING_RETRY_MS: u64 = 10_000;
/// How long the edge waits for a reply before it counts as a failure.
pub const QUERY_TIMEOUT_MS: u64 = 3_000;
/// Token secret lifetime. The previous secret is still accepted.
pub const TOKEN_ROTATE_MS: u64 = 5 * 60 * 1000;
/// Length of the tokens we hand out: truncated SHA-1.
pub const TOKEN_LEN: usize = 8;
/// Longest token we accept from others.
pub const TOKEN_MAX: usize = 64;
/// Longest transaction id we accept.
pub const TRANSACTION_ID_MAX: usize = 32;
/// Longest `v` (client version) we keep.
pub const VERSION_MAX: usize = 32;
/// How long an announced peer is kept.
pub const PEER_TTL_MS: u64 = 30 * 60 * 1000;
/// Info hashes the peer store tracks at most.
pub const PEER_STORE_HASHES_MAX: usize = 2_000;
/// Peers kept per info hash at most.
pub const PEER_STORE_PEERS_MAX: usize = 200;
/// Peers returned in one `get_peers` reply at most.
pub const VALUES_MAX: usize = 50;
/// Inbound query burst allowed per IP.
pub const RATE_BURST: u64 = 50;
/// Inbound queries per second allowed per IP, sustained.
pub const RATE_PER_SEC: u64 = 10;
/// IPs the rate limiter tracks at most.
pub const RATE_IPS_MAX: usize = 8_192;
/// Candidates a lookup keeps at most.
pub const LOOKUP_CANDIDATES_MAX: usize = 256;
/// Queries one lookup sends at most.
pub const LOOKUP_QUERIES_MAX: usize = 128;
/// Distinct peers one lookup collects at most.
pub const LOOKUP_PEERS_MAX: usize = 2_000;
/// Largest saved routing table we read back.
pub const STATE_MAX: usize = 64 * 1024;

/// KRPC error code: generic error.
pub const ERROR_GENERIC: i64 = 201;
/// KRPC error code: server error.
pub const ERROR_SERVER: i64 = 202;
/// KRPC error code: protocol error (malformed packet, bad arguments, bad token).
pub const ERROR_PROTOCOL: i64 = 203;
/// KRPC error code: method unknown.
pub const ERROR_METHOD_UNKNOWN: i64 = 204;

// Errors

/// Why a DHT datagram or saved state could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DhtError {
    /// Input longer than its cap.
    TooLarge(usize),
    /// Not valid bencode.
    Bencode(bencode::Error),
    /// Valid bencode but a required field is missing or has the wrong shape.
    Malformed(&'static str),
    /// A query with a method we do not know.
    UnknownMethod,
}

impl fmt::Display for DhtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DhtError::TooLarge(n) => write!(f, "dht input too large: {n} bytes"),
            DhtError::Bencode(e) => write!(f, "dht bencode: {e}"),
            DhtError::Malformed(what) => write!(f, "dht message malformed: {what}"),
            DhtError::UnknownMethod => f.write_str("dht query method unknown"),
        }
    }
}

impl std::error::Error for DhtError {}

// Node ids

/// A 160 bit DHT node id. Also used for lookup targets and XOR distances.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct NodeId(pub [u8; ID_LEN]);

impl NodeId {
    /// The raw bytes.
    pub fn as_bytes(&self) -> &[u8; ID_LEN] {
        &self.0
    }

    /// Exactly 20 bytes, or `None`.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        <[u8; ID_LEN]>::try_from(bytes).ok().map(NodeId)
    }

    /// XOR distance. Compare distances with `Ord`.
    pub fn distance(&self, other: &NodeId) -> NodeId {
        let mut out = [0u8; ID_LEN];
        for ((o, a), b) in out.iter_mut().zip(self.0.iter()).zip(other.0.iter()) {
            *o = a ^ b;
        }
        NodeId(out)
    }

    /// Bucket of `other` in a table owned by `self`: 159 minus the number of
    /// leading zero bits of the distance. `None` when the ids are equal.
    pub fn bucket_index(&self, other: &NodeId) -> Option<usize> {
        let d = self.distance(other);
        for (i, b) in d.0.iter().enumerate() {
            if *b != 0 {
                let lz = i * 8 + b.leading_zeros() as usize;
                return Some(BUCKETS - 1 - lz);
            }
        }
        None
    }
}

impl From<InfoHash> for NodeId {
    fn from(h: InfoHash) -> Self {
        NodeId(h.0)
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({})", hex_encode(&self.0))
    }
}

/// A random id that falls in bucket `index` of a table owned by `own`, built
/// from 20 random bytes. Used to refresh a bucket. `index` is clamped to 159.
pub fn random_id_in_bucket(own: &NodeId, index: usize, random: [u8; ID_LEN]) -> NodeId {
    let index = index.min(BUCKETS - 1);
    let byte = ID_LEN - 1 - index / 8;
    let bit = index % 8;
    let mut dist = random;
    for (i, d) in dist.iter_mut().enumerate() {
        if i < byte {
            *d = 0;
        } else if i == byte {
            *d = (*d & ((1u8 << bit) - 1)) | (1u8 << bit);
        }
    }
    own.distance(&NodeId(dist))
}

/// True for an address worth talking to: nonzero port, not unspecified,
/// broadcast or multicast.
pub fn valid_addr(addr: &SocketAddrV4) -> bool {
    let ip = addr.ip();
    addr.port() != 0 && !ip.is_unspecified() && !ip.is_broadcast() && !ip.is_multicast()
}

// Compact encodings

/// A node as it travels in `nodes`: id and IPv4 address.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct CompactNode {
    /// The node's id.
    pub id: NodeId,
    /// Where it listens.
    pub addr: SocketAddrV4,
}

/// Compact peer info: 4 address bytes and 2 port bytes, big endian.
pub fn encode_peer(addr: &SocketAddrV4) -> [u8; COMPACT_PEER_LEN] {
    let [a, b, c, d] = addr.ip().octets();
    let [p, q] = addr.port().to_be_bytes();
    [a, b, c, d, p, q]
}

/// Parses exactly 6 bytes of compact peer info.
pub fn decode_peer(bytes: &[u8]) -> Option<SocketAddrV4> {
    let [a, b, c, d, p, q] = <[u8; COMPACT_PEER_LEN]>::try_from(bytes).ok()?;
    Some(SocketAddrV4::new(
        Ipv4Addr::new(a, b, c, d),
        u16::from_be_bytes([p, q]),
    ))
}

/// Compact node info for a list of nodes, 26 bytes each.
pub fn encode_nodes(nodes: &[CompactNode]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nodes.len() * COMPACT_NODE_LEN);
    for n in nodes {
        out.extend_from_slice(&n.id.0);
        out.extend_from_slice(&encode_peer(&n.addr));
    }
    out
}

/// Parses compact node info. The length must be a multiple of 26.
pub fn decode_nodes(bytes: &[u8]) -> Result<Vec<CompactNode>, DhtError> {
    if !bytes.len().is_multiple_of(COMPACT_NODE_LEN) {
        return Err(DhtError::Malformed("nodes length"));
    }
    bytes
        .chunks_exact(COMPACT_NODE_LEN)
        .map(|chunk| {
            let (id, addr) = chunk.split_at(ID_LEN);
            Ok(CompactNode {
                id: NodeId::from_slice(id).ok_or(DhtError::Malformed("nodes"))?,
                addr: decode_peer(addr).ok_or(DhtError::Malformed("nodes"))?,
            })
        })
        .collect()
}

// KRPC messages

/// One KRPC datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Transaction id, echoed in the reply.
    pub t: Vec<u8>,
    /// Client version, if sent.
    pub v: Option<Vec<u8>>,
    /// Query, response or error.
    pub body: Body,
}

/// The three KRPC message types (`y` is `q`, `r` or `e`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    /// `y = q`.
    Query(Query),
    /// `y = r`.
    Response(Response),
    /// `y = e`.
    Error(ErrorBody),
}

/// The four BEP 5 queries. `id` is always the sender's node id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Query {
    /// `ping`.
    Ping {
        /// Sender id.
        id: NodeId,
    },
    /// `find_node`.
    FindNode {
        /// Sender id.
        id: NodeId,
        /// The id looked for.
        target: NodeId,
    },
    /// `get_peers`.
    GetPeers {
        /// Sender id.
        id: NodeId,
        /// Torrent looked for.
        info_hash: InfoHash,
    },
    /// `announce_peer`.
    AnnouncePeer {
        /// Sender id.
        id: NodeId,
        /// Torrent announced.
        info_hash: InfoHash,
        /// Peer port, ignored when `implied_port` is set.
        port: u16,
        /// Token from an earlier `get_peers` reply.
        token: Vec<u8>,
        /// Use the UDP source port instead of `port`.
        implied_port: bool,
    },
}

impl Query {
    /// The sender's node id.
    pub fn id(&self) -> NodeId {
        match self {
            Query::Ping { id }
            | Query::FindNode { id, .. }
            | Query::GetPeers { id, .. }
            | Query::AnnouncePeer { id, .. } => *id,
        }
    }

    /// The method name sent in `q`.
    pub fn method(&self) -> &'static str {
        match self {
            Query::Ping { .. } => "ping",
            Query::FindNode { .. } => "find_node",
            Query::GetPeers { .. } => "get_peers",
            Query::AnnouncePeer { .. } => "announce_peer",
        }
    }
}

/// A response. Which fields are set depends on the query it answers.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Response {
    /// Responder id.
    pub id: NodeId,
    /// `nodes`, for `find_node` and `get_peers`.
    pub nodes: Option<Vec<CompactNode>>,
    /// `values`, for `get_peers`. IPv6 entries are dropped on decode.
    pub values: Option<Vec<SocketAddrV4>>,
    /// `token`, for `get_peers`.
    pub token: Option<Vec<u8>>,
}

/// A KRPC error: code and message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorBody {
    /// 201 to 204, or anything the sender chose.
    pub code: i64,
    /// Untrusted text, raw bytes.
    pub message: Vec<u8>,
}

fn id_value(id: &NodeId) -> Value {
    Value::Bytes(id.0.to_vec())
}

/// Encodes a KRPC message to bencode.
pub fn encode(msg: &Message) -> Vec<u8> {
    let mut top = BTreeMap::new();
    top.insert(b"t".to_vec(), Value::Bytes(msg.t.clone()));
    if let Some(v) = &msg.v {
        top.insert(b"v".to_vec(), Value::Bytes(v.clone()));
    }
    match &msg.body {
        Body::Query(q) => {
            top.insert(b"y".to_vec(), Value::from("q"));
            top.insert(b"q".to_vec(), Value::from(q.method()));
            let mut a = BTreeMap::new();
            a.insert(b"id".to_vec(), id_value(&q.id()));
            match q {
                Query::Ping { .. } => {}
                Query::FindNode { target, .. } => {
                    a.insert(b"target".to_vec(), id_value(target));
                }
                Query::GetPeers { info_hash, .. } => {
                    a.insert(b"info_hash".to_vec(), Value::Bytes(info_hash.0.to_vec()));
                }
                Query::AnnouncePeer {
                    info_hash,
                    port,
                    token,
                    implied_port,
                    ..
                } => {
                    a.insert(b"info_hash".to_vec(), Value::Bytes(info_hash.0.to_vec()));
                    a.insert(b"port".to_vec(), Value::Int(i64::from(*port)));
                    a.insert(b"token".to_vec(), Value::Bytes(token.clone()));
                    if *implied_port {
                        a.insert(b"implied_port".to_vec(), Value::Int(1));
                    }
                }
            }
            top.insert(b"a".to_vec(), Value::Dict(a));
        }
        Body::Response(r) => {
            top.insert(b"y".to_vec(), Value::from("r"));
            let mut d = BTreeMap::new();
            d.insert(b"id".to_vec(), id_value(&r.id));
            if let Some(nodes) = &r.nodes {
                d.insert(b"nodes".to_vec(), Value::Bytes(encode_nodes(nodes)));
            }
            if let Some(values) = &r.values {
                let list = values
                    .iter()
                    .map(|p| Value::Bytes(encode_peer(p).to_vec()))
                    .collect();
                d.insert(b"values".to_vec(), Value::List(list));
            }
            if let Some(token) = &r.token {
                d.insert(b"token".to_vec(), Value::Bytes(token.clone()));
            }
            top.insert(b"r".to_vec(), Value::Dict(d));
        }
        Body::Error(e) => {
            top.insert(b"y".to_vec(), Value::from("e"));
            top.insert(
                b"e".to_vec(),
                Value::List(vec![Value::Int(e.code), Value::Bytes(e.message.clone())]),
            );
        }
    }
    bencode::encode(&Value::Dict(top))
}

/// Decodes a KRPC datagram. Inputs over `DHT_DATAGRAM_MAX` are refused.
pub fn decode(buf: &[u8]) -> Result<Message, DhtError> {
    if buf.len() > DHT_DATAGRAM_MAX {
        return Err(DhtError::TooLarge(buf.len()));
    }
    let root = bencode::decode(buf).map_err(DhtError::Bencode)?;
    let t = root
        .get(b"t")
        .and_then(Value::as_bytes)
        .filter(|t| t.len() <= TRANSACTION_ID_MAX)
        .ok_or(DhtError::Malformed("t"))?
        .to_vec();
    let v = root
        .get(b"v")
        .and_then(Value::as_bytes)
        .filter(|v| v.len() <= VERSION_MAX)
        .map(<[u8]>::to_vec);
    let y = root
        .get(b"y")
        .and_then(Value::as_bytes)
        .ok_or(DhtError::Malformed("y"))?;
    let body = match y {
        b"q" => Body::Query(decode_query(&root)?),
        b"r" => Body::Response(decode_response(
            root.get(b"r").ok_or(DhtError::Malformed("r"))?,
        )?),
        b"e" => Body::Error(decode_error(
            root.get(b"e").ok_or(DhtError::Malformed("e"))?,
        )?),
        _ => return Err(DhtError::Malformed("y")),
    };
    Ok(Message { t, v, body })
}

fn id_field(dict: &Value, key: &'static str) -> Result<NodeId, DhtError> {
    dict.get(key.as_bytes())
        .and_then(Value::as_bytes)
        .and_then(NodeId::from_slice)
        .ok_or(DhtError::Malformed(key))
}

fn decode_query(root: &Value) -> Result<Query, DhtError> {
    let q = root
        .get(b"q")
        .and_then(Value::as_bytes)
        .ok_or(DhtError::Malformed("q"))?;
    let a = root
        .get(b"a")
        .filter(|a| a.as_dict().is_some())
        .ok_or(DhtError::Malformed("a"))?;
    let id = id_field(a, "id")?;
    match q {
        b"ping" => Ok(Query::Ping { id }),
        b"find_node" => Ok(Query::FindNode {
            id,
            target: id_field(a, "target")?,
        }),
        b"get_peers" => Ok(Query::GetPeers {
            id,
            info_hash: InfoHash(id_field(a, "info_hash")?.0),
        }),
        b"announce_peer" => {
            let info_hash = InfoHash(id_field(a, "info_hash")?.0);
            let implied_port = a
                .get(b"implied_port")
                .and_then(Value::as_int)
                .is_some_and(|n| n != 0);
            let port = match a.get(b"port").and_then(Value::as_int) {
                Some(p) => u16::try_from(p).map_err(|_| DhtError::Malformed("port"))?,
                None if implied_port => 0,
                None => return Err(DhtError::Malformed("port")),
            };
            let token = a
                .get(b"token")
                .and_then(Value::as_bytes)
                .filter(|t| t.len() <= TOKEN_MAX)
                .ok_or(DhtError::Malformed("token"))?
                .to_vec();
            Ok(Query::AnnouncePeer {
                id,
                info_hash,
                port,
                token,
                implied_port,
            })
        }
        _ => Err(DhtError::UnknownMethod),
    }
}

fn decode_response(r: &Value) -> Result<Response, DhtError> {
    if r.as_dict().is_none() {
        return Err(DhtError::Malformed("r"));
    }
    let id = id_field(r, "id")?;
    let nodes = match r.get(b"nodes") {
        Some(v) => Some(decode_nodes(
            v.as_bytes().ok_or(DhtError::Malformed("nodes"))?,
        )?),
        None => None,
    };
    let values = match r.get(b"values") {
        Some(v) => {
            let list = v.as_list().ok_or(DhtError::Malformed("values"))?;
            // IPv6 (18 byte) and other odd entries are skipped, not fatal.
            Some(
                list.iter()
                    .filter_map(|item| item.as_bytes().and_then(decode_peer))
                    .collect(),
            )
        }
        None => None,
    };
    let token = match r.get(b"token") {
        Some(v) => Some(
            v.as_bytes()
                .filter(|t| t.len() <= TOKEN_MAX)
                .ok_or(DhtError::Malformed("token"))?
                .to_vec(),
        ),
        None => None,
    };
    Ok(Response {
        id,
        nodes,
        values,
        token,
    })
}

fn decode_error(e: &Value) -> Result<ErrorBody, DhtError> {
    let list = e.as_list().ok_or(DhtError::Malformed("e"))?;
    let code = list
        .first()
        .and_then(Value::as_int)
        .ok_or(DhtError::Malformed("e"))?;
    let message = list
        .get(1)
        .and_then(Value::as_bytes)
        .map(<[u8]>::to_vec)
        .unwrap_or_default();
    Ok(ErrorBody { code, message })
}

/// The error reply owed for a query that failed to decode: 204 for an unknown
/// method, 203 for anything else malformed. `None` when the input is not a
/// query with a usable transaction id (never answer a bad response).
pub fn query_error_reply(buf: &[u8], err: &DhtError) -> Option<Message> {
    if matches!(err, DhtError::TooLarge(_) | DhtError::Bencode(_)) {
        return None;
    }
    let root = bencode::decode(buf).ok()?;
    if root.get(b"y").and_then(Value::as_bytes) != Some(b"q".as_slice()) {
        return None;
    }
    let t = root
        .get(b"t")
        .and_then(Value::as_bytes)
        .filter(|t| t.len() <= TRANSACTION_ID_MAX)?;
    let (code, text) = match err {
        DhtError::UnknownMethod => (ERROR_METHOD_UNKNOWN, "Method Unknown"),
        _ => (ERROR_PROTOCOL, "Protocol Error"),
    };
    Some(Message {
        t: t.to_vec(),
        v: None,
        body: Body::Error(ErrorBody {
            code,
            message: text.as_bytes().to_vec(),
        }),
    })
}

// Routing table

/// BEP 5 node health.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeState {
    /// Answered within 15 minutes, or answered once and queried us within 15 minutes.
    Good,
    /// Not known to be good or bad.
    Questionable,
    /// Failed `BAD_FAILS` queries in a row.
    Bad,
}

/// How we heard from a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Heard {
    /// It answered one of our queries.
    Response,
    /// It sent us a query.
    Query,
}

/// What [`RoutingTable::heard`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Insert {
    /// Added to its bucket (possibly replacing a bad node).
    Inserted,
    /// Already present; times updated.
    Updated,
    /// Our own id, a bad address, or an id or address clash.
    Ignored,
    /// Bucket full of good or questionable nodes. The node went to the
    /// replacement cache; `ping` lists questionable nodes to check now.
    Full {
        /// Questionable nodes to ping; if they fail, the newcomer takes a slot.
        ping: Vec<CompactNode>,
    },
}

/// One routing table entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The node.
    pub node: CompactNode,
    /// Last time it answered one of our queries.
    pub last_response_ms: Option<u64>,
    /// Last time it sent us a query.
    pub last_query_ms: Option<u64>,
    /// Last time we pinged it to check on it.
    pub last_ping_ms: Option<u64>,
    /// Failed queries in a row.
    pub fails: u32,
}

impl Entry {
    fn new(node: CompactNode) -> Self {
        Self {
            node,
            last_response_ms: None,
            last_query_ms: None,
            last_ping_ms: None,
            fails: 0,
        }
    }

    fn record(&mut self, heard: Heard, now_ms: u64) {
        match heard {
            Heard::Response => {
                self.last_response_ms = Some(now_ms);
                self.fails = 0;
            }
            Heard::Query => self.last_query_ms = Some(now_ms),
        }
    }

    /// Health at `now_ms`.
    pub fn state(&self, now_ms: u64) -> NodeState {
        if self.fails >= BAD_FAILS {
            return NodeState::Bad;
        }
        let recent = |t: Option<u64>| t.is_some_and(|t| now_ms.saturating_sub(t) < GOOD_WINDOW_MS);
        if recent(self.last_response_ms)
            || (self.last_response_ms.is_some() && recent(self.last_query_ms))
        {
            NodeState::Good
        } else {
            NodeState::Questionable
        }
    }

    fn ping_due(&self, now_ms: u64) -> bool {
        self.last_ping_ms
            .is_none_or(|t| now_ms.saturating_sub(t) >= PING_RETRY_MS)
    }
}

#[derive(Debug, Clone, Default)]
struct Bucket {
    entries: Vec<Entry>,
    replacements: Vec<CompactNode>,
    last_changed_ms: u64,
}

/// Kademlia routing table: 160 buckets of up to 8 nodes, indexed by the
/// number of leading zero bits of the XOR distance to our own id.
#[derive(Debug, Clone)]
pub struct RoutingTable {
    own: NodeId,
    buckets: Vec<Bucket>,
}

impl RoutingTable {
    /// An empty table for `own`.
    pub fn new(own: NodeId, now_ms: u64) -> Self {
        Self {
            own,
            buckets: (0..BUCKETS)
                .map(|_| Bucket {
                    last_changed_ms: now_ms,
                    ..Bucket::default()
                })
                .collect(),
        }
    }

    /// Our own id.
    pub fn own_id(&self) -> NodeId {
        self.own
    }

    /// Nodes in the table, whatever their state.
    pub fn len(&self) -> usize {
        self.buckets.iter().map(|b| b.entries.len()).sum()
    }

    /// True when no node is known.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Nodes in `state` at `now_ms`.
    pub fn count(&self, state: NodeState, now_ms: u64) -> usize {
        self.entries().filter(|e| e.state(now_ms) == state).count()
    }

    /// All entries, bucket by bucket.
    pub fn entries(&self) -> impl Iterator<Item = &Entry> + '_ {
        self.buckets.iter().flat_map(|b| b.entries.iter())
    }

    /// The entry for `id`, if present.
    pub fn get(&self, id: &NodeId) -> Option<&Entry> {
        self.entries().find(|e| e.node.id == *id)
    }

    /// Records that we heard from `node`, inserting it if there is room.
    /// A known id at a new address is ignored (first address wins), and so
    /// is a new id at an address another id already holds.
    pub fn heard(&mut self, node: CompactNode, heard: Heard, now_ms: u64) -> Insert {
        if node.id == self.own || !valid_addr(&node.addr) {
            return Insert::Ignored;
        }
        if self
            .entries()
            .any(|e| e.node.addr == node.addr && e.node.id != node.id)
        {
            return Insert::Ignored;
        }
        let Some(bucket) = self
            .own
            .bucket_index(&node.id)
            .and_then(|i| self.buckets.get_mut(i))
        else {
            return Insert::Ignored;
        };
        if let Some(e) = bucket.entries.iter_mut().find(|e| e.node.id == node.id) {
            if e.node.addr != node.addr {
                return Insert::Ignored;
            }
            e.record(heard, now_ms);
            bucket.last_changed_ms = now_ms;
            return Insert::Updated;
        }
        let mut entry = Entry::new(node);
        entry.record(heard, now_ms);
        if bucket.entries.len() < K {
            bucket.entries.push(entry);
            bucket.replacements.retain(|r| r.id != node.id);
            bucket.last_changed_ms = now_ms;
            return Insert::Inserted;
        }
        if let Some(slot) = bucket
            .entries
            .iter_mut()
            .find(|e| e.state(now_ms) == NodeState::Bad)
        {
            *slot = entry;
            bucket.replacements.retain(|r| r.id != node.id);
            bucket.last_changed_ms = now_ms;
            return Insert::Inserted;
        }
        bucket.replacements.retain(|r| r.id != node.id);
        bucket.replacements.push(node);
        if bucket.replacements.len() > K {
            bucket.replacements.remove(0);
        }
        let ping = if heard == Heard::Response {
            bucket
                .entries
                .iter_mut()
                .filter(|e| e.state(now_ms) == NodeState::Questionable && e.ping_due(now_ms))
                .map(|e| {
                    e.last_ping_ms = Some(now_ms);
                    e.node
                })
                .collect()
        } else {
            Vec::new()
        };
        Insert::Full { ping }
    }

    /// Records a failed query to `addr`. A node that turns bad is replaced
    /// by the newest node in its bucket's replacement cache, if any.
    pub fn failed(&mut self, addr: SocketAddrV4, now_ms: u64) {
        for bucket in &mut self.buckets {
            if let Some(e) = bucket.entries.iter_mut().find(|e| e.node.addr == addr) {
                e.fails = e.fails.saturating_add(1);
                if e.state(now_ms) == NodeState::Bad
                    && let Some(rep) = bucket.replacements.pop()
                {
                    *e = Entry::new(rep);
                    bucket.last_changed_ms = now_ms;
                }
                return;
            }
        }
    }

    /// Up to `k` non bad nodes closest to `target`, nearest first.
    pub fn closest(&self, target: &NodeId, k: usize, now_ms: u64) -> Vec<CompactNode> {
        let mut nodes: Vec<CompactNode> = self
            .entries()
            .filter(|e| e.state(now_ms) != NodeState::Bad)
            .map(|e| e.node)
            .collect();
        nodes.sort_by_key(|n| n.id.distance(target));
        nodes.truncate(k);
        nodes
    }

    /// Up to `max` questionable nodes due for a ping; marks them pinged.
    pub fn nodes_to_ping(&mut self, now_ms: u64, max: usize) -> Vec<CompactNode> {
        let mut out = Vec::new();
        for e in self.buckets.iter_mut().flat_map(|b| b.entries.iter_mut()) {
            if out.len() >= max {
                break;
            }
            if e.state(now_ms) == NodeState::Questionable && e.ping_due(now_ms) {
                e.last_ping_ms = Some(now_ms);
                out.push(e.node);
            }
        }
        out
    }

    /// Non empty buckets unchanged for `REFRESH_MS`. Marks them refreshed, so
    /// the caller should start a `find_node` lookup for
    /// [`random_id_in_bucket`] of each.
    pub fn take_stale_buckets(&mut self, now_ms: u64) -> Vec<usize> {
        let mut out = Vec::new();
        for (i, b) in self.buckets.iter_mut().enumerate() {
            if !b.entries.is_empty() && now_ms.saturating_sub(b.last_changed_ms) >= REFRESH_MS {
                b.last_changed_ms = now_ms;
                out.push(i);
            }
        }
        out
    }

    /// Non bad nodes, good ones first: what is worth saving.
    pub fn nodes_for_save(&self, now_ms: u64) -> Vec<CompactNode> {
        let mut good = Vec::new();
        let mut rest = Vec::new();
        for e in self.entries() {
            match e.state(now_ms) {
                NodeState::Good => good.push(e.node),
                NodeState::Questionable => rest.push(e.node),
                NodeState::Bad => {}
            }
        }
        good.extend(rest);
        good
    }

    /// Our id and the nodes worth keeping, as bencode. Read back with
    /// [`decode_state`].
    pub fn encode_state(&self, now_ms: u64) -> Vec<u8> {
        encode_state(&self.own, &self.nodes_for_save(now_ms))
    }
}

// Tokens

/// `get_peers` tokens: SHA-1 of a secret and the asker's IP, truncated to 8
/// bytes. The secret rotates every five minutes and the previous one is still
/// accepted, so a token lives five to ten minutes.
#[derive(Debug, Clone)]
pub struct Tokens {
    current: [u8; 20],
    previous: Option<[u8; 20]>,
    rotated_ms: u64,
}

impl Tokens {
    /// Starts with a random secret.
    pub fn new(secret: [u8; 20], now_ms: u64) -> Self {
        Self {
            current: secret,
            previous: None,
            rotated_ms: now_ms,
        }
    }

    /// True once the current secret is `TOKEN_ROTATE_MS` old.
    pub fn needs_rotation(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.rotated_ms) >= TOKEN_ROTATE_MS
    }

    /// Makes `secret` current; the old current secret becomes previous.
    pub fn rotate(&mut self, secret: [u8; 20], now_ms: u64) {
        self.previous = Some(self.current);
        self.current = secret;
        self.rotated_ms = now_ms;
    }

    /// The token for `ip` under the current secret.
    pub fn issue(&self, ip: Ipv4Addr) -> Vec<u8> {
        make_token(&self.current, ip).to_vec()
    }

    /// True if `token` was issued to `ip` and has not expired. Without
    /// rotation, tokens die after two periods anyway.
    pub fn check(&self, ip: Ipv4Addr, token: &[u8], now_ms: u64) -> bool {
        let age = now_ms.saturating_sub(self.rotated_ms);
        if age < 2 * TOKEN_ROTATE_MS && token == make_token(&self.current, ip).as_slice() {
            return true;
        }
        match &self.previous {
            Some(prev) if age < TOKEN_ROTATE_MS => token == make_token(prev, ip).as_slice(),
            _ => false,
        }
    }
}

fn make_token(secret: &[u8; 20], ip: Ipv4Addr) -> [u8; TOKEN_LEN] {
    let mut h = Sha1::new();
    h.update(secret);
    h.update(ip.octets());
    let digest = h.finalize();
    let mut out = [0u8; TOKEN_LEN];
    for (o, d) in out.iter_mut().zip(digest.iter()) {
        *o = *d;
    }
    out
}

// Peer store

/// Peers announced to us with `announce_peer`, capped and expiring.
#[derive(Debug, Clone, Default)]
pub struct PeerStore {
    map: HashMap<InfoHash, Vec<(SocketAddrV4, u64)>>,
}

impl PeerStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records `peer` for `info_hash`. When the hash is full, the oldest
    /// peer makes room. Returns false when the store holds too many hashes.
    pub fn announce(&mut self, info_hash: InfoHash, peer: SocketAddrV4, now_ms: u64) -> bool {
        if !self.map.contains_key(&info_hash) && self.map.len() >= PEER_STORE_HASHES_MAX {
            self.expire(now_ms);
            if self.map.len() >= PEER_STORE_HASHES_MAX {
                return false;
            }
        }
        let peers = self.map.entry(info_hash).or_default();
        if let Some(p) = peers.iter_mut().find(|(a, _)| *a == peer) {
            p.1 = now_ms;
            return true;
        }
        if peers.len() >= PEER_STORE_PEERS_MAX
            && let Some(oldest) = peers
                .iter()
                .enumerate()
                .min_by_key(|(_, (_, t))| *t)
                .map(|(i, _)| i)
        {
            peers.swap_remove(oldest);
        }
        peers.push((peer, now_ms));
        true
    }

    /// Up to `max` live peers for `info_hash`, from a window that starts at
    /// a position chosen by `random`, so repeated askers see different peers.
    pub fn peers(
        &self,
        info_hash: &InfoHash,
        now_ms: u64,
        max: usize,
        random: u64,
    ) -> Vec<SocketAddrV4> {
        let Some(list) = self.map.get(info_hash) else {
            return Vec::new();
        };
        let live: Vec<SocketAddrV4> = list
            .iter()
            .filter(|(_, t)| now_ms.saturating_sub(*t) < PEER_TTL_MS)
            .map(|(a, _)| *a)
            .collect();
        if live.is_empty() {
            return live;
        }
        let start = usize::try_from(random % live.len() as u64).unwrap_or(0);
        live.iter()
            .cycle()
            .skip(start)
            .take(max.min(live.len()))
            .copied()
            .collect()
    }

    /// Drops peers older than `PEER_TTL_MS`.
    pub fn expire(&mut self, now_ms: u64) {
        self.map.retain(|_, peers| {
            peers.retain(|(_, t)| now_ms.saturating_sub(*t) < PEER_TTL_MS);
            !peers.is_empty()
        });
    }

    /// Info hashes with at least one stored peer.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// True when nothing is stored.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

// Rate limiter

/// Per IP token bucket for inbound queries: `RATE_BURST` at once,
/// `RATE_PER_SEC` sustained, at most `RATE_IPS_MAX` IPs tracked.
#[derive(Debug, Clone, Default)]
pub struct RateLimiter {
    // Tokens in thousandths, and when they were last refilled.
    map: HashMap<Ipv4Addr, (u64, u64)>,
}

impl RateLimiter {
    /// An empty limiter.
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes one query token for `ip`. False means drop the query.
    pub fn allow(&mut self, ip: Ipv4Addr, now_ms: u64) -> bool {
        if !self.map.contains_key(&ip) && self.map.len() >= RATE_IPS_MAX {
            self.prune(now_ms);
            if self.map.len() >= RATE_IPS_MAX {
                return false;
            }
        }
        let full = RATE_BURST * 1000;
        let (tokens, last) = self.map.entry(ip).or_insert((full, now_ms));
        let refill = now_ms.saturating_sub(*last).saturating_mul(RATE_PER_SEC);
        *tokens = tokens.saturating_add(refill).min(full);
        *last = now_ms;
        if *tokens >= 1000 {
            *tokens -= 1000;
            true
        } else {
            false
        }
    }

    /// Forgets IPs whose bucket has refilled completely.
    pub fn prune(&mut self, now_ms: u64) {
        let full = RATE_BURST * 1000;
        self.map.retain(|_, (tokens, last)| {
            let refill = now_ms.saturating_sub(*last).saturating_mul(RATE_PER_SEC);
            tokens.saturating_add(refill) < full
        });
    }

    /// IPs tracked.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// True when no IP is tracked.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

// Iterative lookup

/// What a lookup asks each node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupKind {
    /// `find_node`: converge on the nodes closest to the target.
    FindNode,
    /// `get_peers`: same, collecting `values` and tokens on the way.
    GetPeers,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandState {
    Fresh,
    InFlight,
    Replied,
    Failed,
}

#[derive(Debug, Clone)]
struct Candidate {
    node: CompactNode,
    dist: NodeId,
    state: CandState,
    token: Option<Vec<u8>>,
}

/// Iterative Kademlia lookup as a state machine. Call [`Lookup::next_queries`]
/// and send them, then feed [`Lookup::on_reply`] and [`Lookup::on_failure`]
/// (timeouts and errors) until [`Lookup::is_done`]. Keeps `ALPHA` queries in
/// flight and stops when the `K` closest live candidates have all answered.
#[derive(Debug, Clone)]
pub struct Lookup {
    target: NodeId,
    kind: LookupKind,
    own: NodeId,
    cands: Vec<Candidate>,
    peers: HashSet<SocketAddrV4>,
    queried: usize,
    in_flight: usize,
}

impl Lookup {
    /// A lookup for `target`. `own` is never queried.
    pub fn new(target: NodeId, kind: LookupKind, own: NodeId) -> Self {
        Self {
            target,
            kind,
            own,
            cands: Vec::new(),
            peers: HashSet::new(),
            queried: 0,
            in_flight: 0,
        }
    }

    /// The target id.
    pub fn target(&self) -> NodeId {
        self.target
    }

    /// The query kind.
    pub fn kind(&self) -> LookupKind {
        self.kind
    }

    /// Queries sent so far.
    pub fn queried(&self) -> usize {
        self.queried
    }

    /// Queries awaiting a reply or a timeout.
    pub fn in_flight(&self) -> usize {
        self.in_flight
    }

    /// True when no candidate is known.
    pub fn is_empty(&self) -> bool {
        self.cands.is_empty()
    }

    /// Distinct peers seen so far.
    pub fn peers_found(&self) -> usize {
        self.peers.len()
    }

    /// Adds candidates. Duplicates (by id or address), our own id and bad
    /// addresses are skipped; the farthest idle candidates fall off past
    /// `LOOKUP_CANDIDATES_MAX`.
    pub fn add_nodes(&mut self, nodes: &[CompactNode]) {
        for n in nodes {
            if n.id == self.own
                || !valid_addr(&n.addr)
                || self
                    .cands
                    .iter()
                    .any(|c| c.node.id == n.id || c.node.addr == n.addr)
            {
                continue;
            }
            let dist = n.id.distance(&self.target);
            let pos = self.cands.partition_point(|c| c.dist < dist);
            self.cands.insert(
                pos,
                Candidate {
                    node: *n,
                    dist,
                    state: CandState::Fresh,
                    token: None,
                },
            );
            if self.cands.len() > LOOKUP_CANDIDATES_MAX
                && let Some(i) = self
                    .cands
                    .iter()
                    .rposition(|c| c.state != CandState::InFlight)
            {
                self.cands.remove(i);
            }
        }
    }

    /// Nodes to query now; they are marked in flight.
    pub fn next_queries(&mut self) -> Vec<CompactNode> {
        let mut out = Vec::new();
        let mut window = 0;
        for c in &mut self.cands {
            if self.in_flight >= ALPHA || self.queried >= LOOKUP_QUERIES_MAX || window >= K {
                break;
            }
            if c.state == CandState::Failed {
                continue;
            }
            window += 1;
            if c.state == CandState::Fresh {
                c.state = CandState::InFlight;
                self.in_flight += 1;
                self.queried += 1;
                out.push(c.node);
            }
        }
        out
    }

    /// True when nothing is in flight and nothing more is worth asking.
    pub fn is_done(&self) -> bool {
        if self.in_flight > 0 {
            return false;
        }
        if self.queried >= LOOKUP_QUERIES_MAX {
            return true;
        }
        !self
            .cands
            .iter()
            .filter(|c| c.state != CandState::Failed)
            .take(K)
            .any(|c| c.state == CandState::Fresh)
    }

    /// Feeds a reply from `from`. Returns peers not seen before. Replies from
    /// nodes we are not waiting on are ignored.
    pub fn on_reply(&mut self, from: SocketAddrV4, resp: &Response) -> Vec<SocketAddrV4> {
        let Some(c) = self
            .cands
            .iter_mut()
            .find(|c| c.node.addr == from && c.state == CandState::InFlight)
        else {
            return Vec::new();
        };
        c.state = CandState::Replied;
        c.token = resp.token.clone();
        self.in_flight = self.in_flight.saturating_sub(1);
        if let Some(nodes) = &resp.nodes {
            self.add_nodes(nodes);
        }
        let mut fresh = Vec::new();
        if self.kind == LookupKind::GetPeers
            && let Some(values) = &resp.values
        {
            for p in values {
                if self.peers.len() >= LOOKUP_PEERS_MAX {
                    break;
                }
                if valid_addr(p) && self.peers.insert(*p) {
                    fresh.push(*p);
                }
            }
        }
        fresh
    }

    /// Feeds a timeout or an error reply from `from`.
    pub fn on_failure(&mut self, from: SocketAddrV4) {
        if let Some(c) = self
            .cands
            .iter_mut()
            .find(|c| c.node.addr == from && c.state == CandState::InFlight)
        {
            c.state = CandState::Failed;
            self.in_flight = self.in_flight.saturating_sub(1);
        }
    }

    /// Up to `k` nodes that answered, nearest first.
    pub fn closest_replied(&self, k: usize) -> Vec<CompactNode> {
        self.cands
            .iter()
            .filter(|c| c.state == CandState::Replied)
            .take(k)
            .map(|c| c.node)
            .collect()
    }

    /// The `K` closest nodes that answered, with the token each gave, for
    /// `announce_peer`. Nodes that gave no token are left out.
    pub fn announce_targets(&self) -> Vec<(CompactNode, Vec<u8>)> {
        self.cands
            .iter()
            .filter(|c| c.state == CandState::Replied)
            .take(K)
            .filter_map(|c| c.token.clone().map(|t| (c.node, t)))
            .collect()
    }
}

// Saved state

/// Bencodes our id and a node list: `d2:id20:...5:nodes<compact>e`.
pub fn encode_state(own: &NodeId, nodes: &[CompactNode]) -> Vec<u8> {
    bencode::encode(&Value::dict([
        ("id", Value::Bytes(own.0.to_vec())),
        ("nodes", Value::Bytes(encode_nodes(nodes))),
    ]))
}

/// Reads back [`encode_state`]: our id and the saved nodes.
pub fn decode_state(buf: &[u8]) -> Result<(NodeId, Vec<CompactNode>), DhtError> {
    if buf.len() > STATE_MAX {
        return Err(DhtError::TooLarge(buf.len()));
    }
    let root = bencode::decode(buf).map_err(DhtError::Bencode)?;
    let id = id_field(&root, "id")?;
    let nodes = decode_nodes(
        root.get(b"nodes")
            .and_then(Value::as_bytes)
            .ok_or(DhtError::Malformed("nodes"))?,
    )?;
    Ok((id, nodes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::Rng;

    fn nodes_26() -> Vec<u8> {
        // A valid stand in for the BEP's "def456..." placeholder.
        let mut b = b"0123456789abcdefghij".to_vec();
        b.extend_from_slice(&[127, 0, 0, 1, 0x1a, 0xe1]);
        b
    }

    fn with_nodes(prefix: &[u8], suffix: &[u8]) -> Vec<u8> {
        let mut out = prefix.to_vec();
        out.extend_from_slice(b"26:");
        out.extend_from_slice(&nodes_26());
        out.extend_from_slice(suffix);
        out
    }

    fn bep5_examples() -> Vec<Vec<u8>> {
        vec![
            b"d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe".to_vec(),
            b"d1:rd2:id20:mnopqrstuvwxyz123456e1:t2:aa1:y1:re".to_vec(),
            b"d1:eli201e23:A Generic Error Ocurrede1:t2:aa1:y1:ee".to_vec(),
            b"d1:ad2:id20:abcdefghij01234567896:target20:mnopqrstuvwxyz123456e1:q9:find_node1:t2:aa1:y1:qe".to_vec(),
            with_nodes(b"d1:rd2:id20:0123456789abcdefghij5:nodes", b"e1:t2:aa1:y1:re"),
            b"d1:ad2:id20:abcdefghij01234567899:info_hash20:mnopqrstuvwxyz123456e1:q9:get_peers1:t2:aa1:y1:qe".to_vec(),
            b"d1:rd2:id20:abcdefghij01234567895:token8:aoeusnth6:valuesl6:axje.u6:idhtnmee1:t2:aa1:y1:re".to_vec(),
            with_nodes(b"d1:rd2:id20:abcdefghij01234567895:nodes", b"5:token8:aoeusnthe1:t2:aa1:y1:re"),
            b"d1:ad2:id20:abcdefghij012345678912:implied_porti1e9:info_hash20:mnopqrstuvwxyz1234564:porti6881e5:token8:aoeusnthe1:q13:announce_peer1:t2:aa1:y1:qe".to_vec(),
            b"d1:rd2:id20:mnopqrstuvwxyz123456e1:t2:aa1:y1:re".to_vec(),
        ]
    }

    fn id(s: &[u8; 20]) -> NodeId {
        NodeId(*s)
    }

    fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::new(a, b, c, d), port)
    }

    // KRPC

    #[test]
    fn bep5_examples_round_trip_byte_for_byte() {
        for packet in bep5_examples() {
            let msg = decode(&packet)
                .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&packet)));
            assert_eq!(encode(&msg), packet, "{}", String::from_utf8_lossy(&packet));
        }
    }

    #[test]
    fn bep5_examples_decode_to_the_right_fields() {
        let ex = bep5_examples();
        let m = decode(&ex[0]).unwrap();
        assert_eq!(m.t, b"aa");
        assert_eq!(m.v, None);
        assert_eq!(
            m.body,
            Body::Query(Query::Ping {
                id: id(b"abcdefghij0123456789")
            })
        );

        let m = decode(&ex[2]).unwrap();
        assert_eq!(
            m.body,
            Body::Error(ErrorBody {
                code: ERROR_GENERIC,
                message: b"A Generic Error Ocurred".to_vec()
            })
        );

        let m = decode(&ex[3]).unwrap();
        assert_eq!(
            m.body,
            Body::Query(Query::FindNode {
                id: id(b"abcdefghij0123456789"),
                target: id(b"mnopqrstuvwxyz123456"),
            })
        );

        let Body::Response(r) = decode(&ex[4]).unwrap().body else {
            panic!("not a response")
        };
        assert_eq!(
            r.nodes,
            Some(vec![CompactNode {
                id: id(b"0123456789abcdefghij"),
                addr: v4(127, 0, 0, 1, 6881),
            }])
        );

        let Body::Response(r) = decode(&ex[6]).unwrap().body else {
            panic!("not a response")
        };
        assert_eq!(r.token.as_deref(), Some(b"aoeusnth".as_slice()));
        // "axje.u" and "idhtnm" as compact peer info.
        assert_eq!(
            r.values,
            Some(vec![
                v4(b'a', b'x', b'j', b'e', u16::from_be_bytes([b'.', b'u'])),
                v4(b'i', b'd', b'h', b't', u16::from_be_bytes([b'n', b'm'])),
            ])
        );

        let m = decode(&ex[8]).unwrap();
        assert_eq!(
            m.body,
            Body::Query(Query::AnnouncePeer {
                id: id(b"abcdefghij0123456789"),
                info_hash: InfoHash(*b"mnopqrstuvwxyz123456"),
                port: 6881,
                token: b"aoeusnth".to_vec(),
                implied_port: true,
            })
        );
    }

    #[test]
    fn bep5_placeholder_nodes_are_rejected() {
        let raw = b"d1:rd2:id20:0123456789abcdefghij5:nodes9:def456...e1:t2:aa1:y1:re";
        assert_eq!(decode(raw), Err(DhtError::Malformed("nodes length")));
    }

    #[test]
    fn version_and_ipv6_values() {
        let raw = b"d1:rd2:id20:abcdefghij01234567896:valuesl6:axje.u18:0123456789abcdefghee1:t2:aa1:v4:UT011:y1:re";
        let m = decode(raw).unwrap();
        assert_eq!(m.v.as_deref(), Some(b"UT01".as_slice()));
        let Body::Response(r) = m.body else {
            panic!("not a response")
        };
        assert_eq!(r.values.map(|v| v.len()), Some(1));
    }

    #[test]
    fn bad_queries_get_the_right_error_codes() {
        let unknown = b"d1:ad2:id20:abcdefghij0123456789e1:q4:pong1:t2:xy1:y1:qe";
        let err = decode(unknown).unwrap_err();
        assert_eq!(err, DhtError::UnknownMethod);
        let reply = query_error_reply(unknown, &err).unwrap();
        assert_eq!(reply.t, b"xy");
        assert!(matches!(
            reply.body,
            Body::Error(ErrorBody { code: 204, .. })
        ));

        let short_id = b"d1:ad2:id3:abce1:q4:ping1:t2:xy1:y1:qe";
        let err = decode(short_id).unwrap_err();
        let reply = query_error_reply(short_id, &err).unwrap();
        assert!(matches!(
            reply.body,
            Body::Error(ErrorBody { code: 203, .. })
        ));

        let bad_response = b"d1:rd2:id3:abce1:t2:xy1:y1:re";
        let err = decode(bad_response).unwrap_err();
        assert_eq!(query_error_reply(bad_response, &err), None);

        assert_eq!(
            query_error_reply(b"garbage", &decode(b"garbage").unwrap_err()),
            None
        );
        let big = vec![b'x'; DHT_DATAGRAM_MAX + 1];
        assert_eq!(decode(&big), Err(DhtError::TooLarge(DHT_DATAGRAM_MAX + 1)));
    }

    #[test]
    fn announce_port_rules() {
        let no_port = b"d1:ad2:id20:abcdefghij01234567899:info_hash20:mnopqrstuvwxyz1234565:token1:xe1:q13:announce_peer1:t2:aa1:y1:qe";
        assert_eq!(decode(no_port), Err(DhtError::Malformed("port")));
        let big_port = b"d1:ad2:id20:abcdefghij01234567899:info_hash20:mnopqrstuvwxyz1234564:porti70000e5:token1:xe1:q13:announce_peer1:t2:aa1:y1:qe";
        assert_eq!(decode(big_port), Err(DhtError::Malformed("port")));
    }

    fn random_node(rng: &mut Rng) -> CompactNode {
        let mut idb = [0u8; 20];
        rng.fill(&mut idb);
        let mut ip = [0u8; 4];
        rng.fill(&mut ip);
        CompactNode {
            id: NodeId(idb),
            addr: SocketAddrV4::new(Ipv4Addr::from(ip), rng.below(65536) as u16),
        }
    }

    fn rbytes(rng: &mut Rng, max: u64) -> Vec<u8> {
        let len = rng.below(max) as usize;
        rng.bytes(len)
    }

    fn random_message(rng: &mut Rng) -> Message {
        let n = |rng: &mut Rng| NodeId(rng.bytes(20).try_into().unwrap());
        let body = match rng.below(7) {
            0 => Body::Query(Query::Ping { id: n(rng) }),
            1 => Body::Query(Query::FindNode {
                id: n(rng),
                target: n(rng),
            }),
            2 => Body::Query(Query::GetPeers {
                id: n(rng),
                info_hash: InfoHash(n(rng).0),
            }),
            3 => Body::Query(Query::AnnouncePeer {
                id: n(rng),
                info_hash: InfoHash(n(rng).0),
                port: rng.below(65536) as u16,
                token: rbytes(rng, 20),
                implied_port: rng.below(2) == 1,
            }),
            4 => Body::Error(ErrorBody {
                code: rng.next_u64() as i64,
                message: rbytes(rng, 40),
            }),
            _ => {
                let count = rng.below(9) as usize;
                let opt = |rng: &mut Rng| rng.below(2) == 1;
                Body::Response(Response {
                    id: n(rng),
                    nodes: opt(rng).then(|| (0..count).map(|_| random_node(rng)).collect()),
                    values: opt(rng).then(|| (0..count).map(|_| random_node(rng).addr).collect()),
                    token: opt(rng).then(|| rbytes(rng, 20)),
                })
            }
        };
        Message {
            t: rbytes(rng, TRANSACTION_ID_MAX as u64 + 1),
            v: (rng.below(2) == 1).then(|| rbytes(rng, 8)),
            body,
        }
    }

    #[test]
    fn random_messages_round_trip() {
        let mut rng = Rng::new(5);
        for _ in 0..2_000 {
            let m = random_message(&mut rng);
            let bytes = encode(&m);
            assert!(bytes.len() <= DHT_DATAGRAM_MAX);
            assert_eq!(decode(&bytes).as_ref(), Ok(&m));
        }
    }

    #[test]
    fn random_datagrams_never_panic() {
        let mut rng = Rng::new(0xD47);
        let examples = bep5_examples();
        for i in 0..20_000 {
            let buf = if i % 2 == 0 {
                let len = rng.below(300) as usize;
                rng.bytes(len)
            } else {
                // Mutate a real packet so the fuzzing gets past the bencode layer.
                let mut b = examples[i % examples.len()].clone();
                for _ in 0..=rng.below(4) {
                    let pos = rng.below(b.len() as u64) as usize;
                    b[pos] = rng.next_u64() as u8;
                }
                if rng.below(4) == 0 {
                    b.truncate(rng.below(b.len() as u64) as usize);
                }
                b
            };
            if let Err(e) = decode(&buf) {
                let _ = query_error_reply(&buf, &e);
            }
            let _ = decode_state(&buf);
            let _ = decode_nodes(&buf);
            let _ = decode_peer(&buf);
        }
    }

    #[test]
    fn compact_round_trip() {
        let mut rng = Rng::new(9);
        let nodes: Vec<CompactNode> = (0..10).map(|_| random_node(&mut rng)).collect();
        let bytes = encode_nodes(&nodes);
        assert_eq!(bytes.len(), 10 * COMPACT_NODE_LEN);
        assert_eq!(decode_nodes(&bytes), Ok(nodes));
        let p = v4(10, 1, 2, 3, 51413);
        assert_eq!(decode_peer(&encode_peer(&p)), Some(p));
        assert_eq!(decode_peer(&[1, 2, 3]), None);
    }

    // Node ids

    #[test]
    fn distance_and_buckets() {
        let a = NodeId([0; 20]);
        let mut b = [0u8; 20];
        b[0] = 0x80;
        assert_eq!(a.bucket_index(&NodeId(b)), Some(159));
        b = [0; 20];
        b[19] = 1;
        assert_eq!(a.bucket_index(&NodeId(b)), Some(0));
        assert_eq!(a.bucket_index(&a), None);
        let x = NodeId([0xff; 20]);
        assert_eq!(x.distance(&a), x);
        assert_eq!(x.distance(&x), a);
    }

    #[test]
    fn random_ids_land_in_their_bucket() {
        let mut rng = Rng::new(3);
        let own = NodeId(rng.bytes(20).try_into().unwrap());
        for idx in 0..BUCKETS {
            let r: [u8; 20] = rng.bytes(20).try_into().unwrap();
            let id = random_id_in_bucket(&own, idx, r);
            assert_eq!(own.bucket_index(&id), Some(idx));
        }
    }

    // Routing table

    fn far(i: u8) -> CompactNode {
        // Bucket 159 of a table owned by the zero id.
        let mut b = [0u8; 20];
        b[0] = 0x80;
        b[19] = i;
        CompactNode {
            id: NodeId(b),
            addr: v4(10, 0, 0, i, 6881),
        }
    }

    #[test]
    fn insertion_and_updates() {
        let mut t = RoutingTable::new(NodeId([0; 20]), 0);
        assert_eq!(t.heard(far(1), Heard::Response, 0), Insert::Inserted);
        assert_eq!(t.heard(far(1), Heard::Query, 5), Insert::Updated);
        assert_eq!(t.len(), 1);
        // Own id, bad address, and an address held by another id.
        let own = CompactNode {
            id: NodeId([0; 20]),
            addr: v4(10, 0, 0, 9, 1),
        };
        assert_eq!(t.heard(own, Heard::Response, 0), Insert::Ignored);
        let mut zero_port = far(2);
        zero_port.addr.set_port(0);
        assert_eq!(t.heard(zero_port, Heard::Response, 0), Insert::Ignored);
        let mut clash = far(3);
        clash.addr = far(1).addr;
        assert_eq!(t.heard(clash, Heard::Response, 0), Insert::Ignored);
        // Same id from a new address keeps the first address.
        let mut moved = far(1);
        moved.addr = v4(10, 9, 9, 9, 1);
        assert_eq!(t.heard(moved, Heard::Response, 0), Insert::Ignored);
        assert_eq!(t.get(&far(1).id).unwrap().node.addr, far(1).addr);
    }

    #[test]
    fn node_states_follow_time() {
        let mut t = RoutingTable::new(NodeId([0; 20]), 0);
        t.heard(far(1), Heard::Response, 1_000);
        t.heard(far(2), Heard::Query, 1_000);
        assert_eq!(t.get(&far(1).id).unwrap().state(1_000), NodeState::Good);
        // Only queried us, never answered: questionable.
        assert_eq!(
            t.get(&far(2).id).unwrap().state(1_000),
            NodeState::Questionable
        );
        let later = 1_000 + GOOD_WINDOW_MS;
        assert_eq!(
            t.get(&far(1).id).unwrap().state(later),
            NodeState::Questionable
        );
        // Answered once, then queried us recently: good again.
        t.heard(far(1), Heard::Query, later);
        assert_eq!(t.get(&far(1).id).unwrap().state(later), NodeState::Good);
        for _ in 0..BAD_FAILS {
            t.failed(far(1).addr, later);
        }
        assert_eq!(t.get(&far(1).id).unwrap().state(later), NodeState::Bad);
        assert_eq!(t.count(NodeState::Bad, later), 1);
    }

    #[test]
    fn full_bucket_of_good_nodes_rejects_newcomers() {
        let mut t = RoutingTable::new(NodeId([0; 20]), 0);
        for i in 1..=K as u8 {
            assert_eq!(t.heard(far(i), Heard::Response, 0), Insert::Inserted);
        }
        assert_eq!(
            t.heard(far(100), Heard::Response, 0),
            Insert::Full { ping: vec![] }
        );
        assert_eq!(t.len(), K);
        assert!(t.get(&far(100).id).is_none());
    }

    #[test]
    fn full_bucket_pings_questionable_and_replaces_on_failure() {
        let mut t = RoutingTable::new(NodeId([0; 20]), 0);
        for i in 1..=K as u8 {
            t.heard(far(i), Heard::Query, 0);
        }
        let Insert::Full { ping } = t.heard(far(100), Heard::Response, 0) else {
            panic!("expected full")
        };
        assert_eq!(ping.len(), K);
        // Not pinged again right away.
        assert_eq!(t.nodes_to_ping(1, 100), vec![]);
        assert_eq!(t.nodes_to_ping(PING_RETRY_MS, 100).len(), K);
        // far(3) fails twice and the cached newcomer takes its place.
        for _ in 0..BAD_FAILS {
            t.failed(far(3).addr, 20_000);
        }
        assert!(t.get(&far(3).id).is_none());
        assert!(t.get(&far(100).id).is_some());
        assert_eq!(t.len(), K);
    }

    #[test]
    fn bad_nodes_are_evicted_by_newcomers() {
        let mut t = RoutingTable::new(NodeId([0; 20]), 0);
        for i in 1..=K as u8 {
            t.heard(far(i), Heard::Response, 0);
        }
        for _ in 0..BAD_FAILS {
            t.failed(far(5).addr, 10);
        }
        assert_eq!(t.get(&far(5).id).unwrap().state(10), NodeState::Bad);
        assert_eq!(t.heard(far(200), Heard::Query, 20), Insert::Inserted);
        assert!(t.get(&far(5).id).is_none());
        assert!(t.get(&far(200).id).is_some());
    }

    #[test]
    fn closest_search_orders_by_distance_and_skips_bad() {
        let mut rng = Rng::new(11);
        let own = NodeId(rng.bytes(20).try_into().unwrap());
        let mut t = RoutingTable::new(own, 0);
        let mut all = Vec::new();
        for _ in 0..500 {
            let n = random_node(&mut rng);
            if valid_addr(&n.addr) && t.heard(n, Heard::Response, 0) == Insert::Inserted {
                all.push(n);
            }
        }
        let target = NodeId(rng.bytes(20).try_into().unwrap());
        all.sort_by_key(|n| n.id.distance(&target));
        let got = t.closest(&target, K, 0);
        assert_eq!(got, all[..K].to_vec());
        for _ in 0..BAD_FAILS {
            t.failed(all[0].addr, 0);
        }
        // all[0] went bad; its bucket's replacement cache may have filled the slot.
        let mut live: Vec<CompactNode> = t
            .entries()
            .filter(|e| e.state(0) != NodeState::Bad)
            .map(|e| e.node)
            .collect();
        live.sort_by_key(|n| n.id.distance(&target));
        let got = t.closest(&target, K, 0);
        assert!(!got.contains(&all[0]));
        assert_eq!(got, live[..K].to_vec());
    }

    #[test]
    fn stale_buckets_come_up_for_refresh_once() {
        let mut t = RoutingTable::new(NodeId([0; 20]), 0);
        t.heard(far(1), Heard::Response, 0);
        assert!(t.take_stale_buckets(REFRESH_MS - 1).is_empty());
        assert_eq!(t.take_stale_buckets(REFRESH_MS), vec![159]);
        assert!(t.take_stale_buckets(REFRESH_MS + 1).is_empty());
    }

    #[test]
    fn state_round_trip() {
        let mut rng = Rng::new(21);
        let own = NodeId(rng.bytes(20).try_into().unwrap());
        let mut t = RoutingTable::new(own, 0);
        for _ in 0..100 {
            t.heard(random_node(&mut rng), Heard::Response, 0);
        }
        t.heard(random_node(&mut rng), Heard::Query, 0);
        let bytes = t.encode_state(0);
        let (id, nodes) = decode_state(&bytes).unwrap();
        assert_eq!(id, own);
        assert_eq!(nodes, t.nodes_for_save(0));
        assert_eq!(nodes.len(), t.len());
        assert!(decode_state(b"de").is_err());
    }

    // Tokens

    #[test]
    fn tokens_valid_expired_and_wrong_ip() {
        let ip = Ipv4Addr::new(1, 2, 3, 4);
        let other = Ipv4Addr::new(1, 2, 3, 5);
        let mut t = Tokens::new([1; 20], 0);
        let tok = t.issue(ip);
        assert_eq!(tok.len(), TOKEN_LEN);
        assert!(t.check(ip, &tok, 1_000));
        assert!(!t.check(other, &tok, 1_000));
        assert!(!t.check(ip, b"nope", 1_000));
        // One rotation: the previous secret is still accepted.
        assert!(t.needs_rotation(TOKEN_ROTATE_MS));
        t.rotate([2; 20], TOKEN_ROTATE_MS);
        assert!(t.check(ip, &tok, TOKEN_ROTATE_MS + 1));
        assert_ne!(t.issue(ip), tok);
        // Two rotations: expired.
        t.rotate([3; 20], 2 * TOKEN_ROTATE_MS);
        assert!(!t.check(ip, &tok, 2 * TOKEN_ROTATE_MS + 1));
        // No rotation for too long: even current tokens expire.
        let t = Tokens::new([4; 20], 0);
        let tok = t.issue(ip);
        assert!(t.check(ip, &tok, 2 * TOKEN_ROTATE_MS - 1));
        assert!(!t.check(ip, &tok, 2 * TOKEN_ROTATE_MS));
    }

    // Peer store and rate limiter

    #[test]
    fn peer_store_caps_and_expiry() {
        let mut s = PeerStore::new();
        let h = InfoHash([7; 20]);
        for i in 0..PEER_STORE_PEERS_MAX + 10 {
            let ip = Ipv4Addr::from(0x0a00_0000 + i as u32);
            assert!(s.announce(h, SocketAddrV4::new(ip, 1), i as u64));
        }
        let all = s.peers(&h, 1_000, usize::MAX, 0);
        assert_eq!(all.len(), PEER_STORE_PEERS_MAX);
        // The oldest made room.
        assert!(!all.contains(&v4(10, 0, 0, 0, 1)));
        assert_eq!(s.peers(&h, 1_000, VALUES_MAX, 12345).len(), VALUES_MAX);
        assert!(s.peers(&h, 1_000 + PEER_TTL_MS, 10, 0).len() < 10);
        s.expire(10_000 + PEER_TTL_MS);
        assert!(s.is_empty());

        let mut s = PeerStore::new();
        for i in 0..PEER_STORE_HASHES_MAX {
            let mut b = [0u8; 20];
            b[..8].copy_from_slice(&(i as u64).to_be_bytes());
            assert!(s.announce(InfoHash(b), v4(1, 1, 1, 1, 1), 0));
        }
        assert!(!s.announce(InfoHash([0xff; 20]), v4(1, 1, 1, 1, 1), 1));
        assert!(s.announce(InfoHash([0xff; 20]), v4(1, 1, 1, 1, 1), PEER_TTL_MS));
    }

    #[test]
    fn rate_limiter_bursts_then_refills() {
        let mut r = RateLimiter::new();
        let ip = Ipv4Addr::new(9, 9, 9, 9);
        for _ in 0..RATE_BURST {
            assert!(r.allow(ip, 0));
        }
        assert!(!r.allow(ip, 0));
        assert!(r.allow(Ipv4Addr::new(9, 9, 9, 8), 0));
        assert!(!r.allow(ip, 50));
        assert!(r.allow(ip, 1_000 / RATE_PER_SEC));
        r.prune(1_000_000);
        assert!(r.is_empty());
    }

    // Lookup

    /// A synthetic network: each node knows the 16 nodes closest to itself
    /// and 16 random ones, and answers with the K it knows closest to the target.
    struct Net {
        nodes: Vec<CompactNode>,
        known: Vec<Vec<CompactNode>>,
    }

    impl Net {
        fn new(rng: &mut Rng, size: usize) -> Self {
            let nodes: Vec<CompactNode> = (0..size)
                .map(|i| CompactNode {
                    id: NodeId(rng.bytes(20).try_into().unwrap()),
                    addr: SocketAddrV4::new(Ipv4Addr::from(0x0a00_0001 + i as u32), 6881),
                })
                .collect();
            let known = nodes
                .iter()
                .map(|me| {
                    let mut by_dist = nodes.clone();
                    by_dist.sort_by_key(|n| n.id.distance(&me.id));
                    let mut k: Vec<CompactNode> = by_dist[1..17].to_vec();
                    for _ in 0..16 {
                        k.push(nodes[rng.below(size as u64) as usize]);
                    }
                    k
                })
                .collect();
            Self { nodes, known }
        }

        fn reply(&self, addr: SocketAddrV4, target: &NodeId, values: &[SocketAddrV4]) -> Response {
            let i = self.nodes.iter().position(|n| n.addr == addr).unwrap();
            let mut k = self.known[i].clone();
            k.sort_by_key(|n| n.id.distance(target));
            k.truncate(K);
            Response {
                id: self.nodes[i].id,
                nodes: Some(k),
                values: (!values.is_empty()).then(|| values.to_vec()),
                token: Some(vec![i as u8]),
            }
        }

        fn true_closest(&self, target: &NodeId, n: usize) -> Vec<CompactNode> {
            let mut all = self.nodes.clone();
            all.sort_by_key(|n| n.id.distance(target));
            all.truncate(n);
            all
        }
    }

    #[test]
    fn lookup_converges_on_the_closest_nodes() {
        let mut rng = Rng::new(77);
        let net = Net::new(&mut rng, 300);
        let target = NodeId(rng.bytes(20).try_into().unwrap());
        let own = NodeId([0; 20]);
        let mut l = Lookup::new(target, LookupKind::FindNode, own);
        l.add_nodes(&net.nodes[..3]);
        let mut rounds = 0;
        while !l.is_done() {
            let qs = l.next_queries();
            assert!(qs.len() <= ALPHA);
            assert!(l.in_flight() <= ALPHA);
            for q in qs {
                l.on_reply(q.addr, &net.reply(q.addr, &target, &[]));
            }
            rounds += 1;
            assert!(rounds < 200);
        }
        assert_eq!(l.closest_replied(K), net.true_closest(&target, K));
        assert!(l.queried() <= LOOKUP_QUERIES_MAX);
    }

    #[test]
    fn lookup_handles_timeouts_and_collects_peers_and_tokens() {
        let mut rng = Rng::new(78);
        let net = Net::new(&mut rng, 300);
        let target = NodeId(rng.bytes(20).try_into().unwrap());
        let truth = net.true_closest(&target, K + 1);
        let dead = truth[0].addr;
        let holders: Vec<SocketAddrV4> = truth[1..4].iter().map(|n| n.addr).collect();
        let peer = v4(192, 0, 2, 1, 51413);

        let mut l = Lookup::new(target, LookupKind::GetPeers, NodeId([0; 20]));
        l.add_nodes(&net.nodes[..3]);
        let mut found = Vec::new();
        while !l.is_done() {
            for q in l.next_queries() {
                if q.addr == dead {
                    l.on_failure(q.addr);
                    continue;
                }
                let values = if holders.contains(&q.addr) {
                    vec![peer, peer]
                } else {
                    vec![]
                };
                found.extend(l.on_reply(q.addr, &net.reply(q.addr, &target, &values)));
            }
        }
        // The peer is reported once, however many nodes hold it.
        assert_eq!(found, vec![peer]);
        let replied = l.closest_replied(K);
        assert!(!replied.iter().any(|n| n.addr == dead));
        assert_eq!(replied, truth[1..=K].to_vec());
        let targets = l.announce_targets();
        assert_eq!(targets.len(), K);
        assert!(targets.iter().all(|(_, t)| t.len() == 1));
    }

    #[test]
    fn lookup_ignores_unsolicited_replies_and_own_id() {
        let own = NodeId([1; 20]);
        let mut l = Lookup::new(NodeId([2; 20]), LookupKind::FindNode, own);
        l.add_nodes(&[CompactNode {
            id: own,
            addr: v4(1, 1, 1, 1, 1),
        }]);
        assert!(l.is_empty());
        assert!(l.is_done());
        let a = CompactNode {
            id: NodeId([3; 20]),
            addr: v4(1, 1, 1, 3, 1),
        };
        l.add_nodes(&[a, a]);
        let resp = Response {
            id: a.id,
            ..Response::default()
        };
        // Not queried yet: ignored.
        assert!(l.on_reply(a.addr, &resp).is_empty());
        assert!(l.closest_replied(K).is_empty());
        assert_eq!(l.next_queries(), vec![a]);
        assert!(!l.is_done());
        l.on_reply(a.addr, &resp);
        assert!(l.is_done());
        assert_eq!(l.closest_replied(K), vec![a]);
        // Only one answer counts.
        l.on_reply(a.addr, &resp);
        assert_eq!(l.in_flight(), 0);
    }

    #[test]
    fn lookup_caps_candidates() {
        let mut rng = Rng::new(4);
        let mut l = Lookup::new(NodeId([0; 20]), LookupKind::FindNode, NodeId([9; 20]));
        let many: Vec<CompactNode> = (0..1_000).map(|_| random_node(&mut rng)).collect();
        l.add_nodes(&many);
        assert_eq!(l.cands.len(), LOOKUP_CANDIDATES_MAX);
        assert!(l.cands.windows(2).all(|w| w[0].dist <= w[1].dist));
    }
}
