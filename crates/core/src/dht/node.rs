//! Edge: the DHT UDP socket task.
//!
//! One tokio task owns the UDP socket and every piece of DHT state (routing
//! table, tokens, peer store, rate limiter, running lookups). [`DhtHandle`]
//! talks to it over a channel. All protocol decisions are made by the pure
//! code in [`super`]; this file only moves bytes, keeps time and matches
//! transaction ids.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use sha1::{Digest, Sha1};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use super::{
    Body, CompactNode, ErrorBody, Heard, Insert, K, Lookup, LookupKind, Message, NodeId, PeerStore,
    QUERY_TIMEOUT_MS, Query, RateLimiter, Response, RoutingTable, Tokens, VALUES_MAX, decode,
    decode_state, encode, query_error_reply, random_id_in_bucket,
};
use crate::id::InfoHash;
use crate::limits::DHT_DATAGRAM_MAX;
use crate::net::dial::{self, NetConfig};

/// Client version sent in `v`: "WP" and version 0.1.
const VERSION: &[u8; 4] = b"WP\x00\x01";
/// How often timeouts and maintenance run.
const TICK: Duration = Duration::from_millis(250);
/// A lookup started with an empty table waits this long for bootstrap.
const SEED_WAIT_MS: u64 = 10_000;
/// Bootstrap again this often while the table holds fewer than `K` nodes.
const REBOOTSTRAP_MS: u64 = 30_000;
/// Peer store expiry and rate limiter pruning interval.
const MAINTENANCE_MS: u64 = 30_000;
/// Questionable nodes pinged per tick at most.
const PINGS_PER_TICK: usize = 8;
/// Stale buckets refreshed per tick at most.
const REFRESHES_PER_TICK: usize = 2;
/// Peers buffered for a `get_peers` receiver; more are dropped while it is full.
const PEER_CHANNEL: usize = 512;
/// Commands buffered for the socket task.
const COMMAND_CHANNEL: usize = 64;
/// Transactions in flight at most; queries beyond that are not sent.
const PENDING_MAX: usize = 4_096;
/// DNS lookup timeout per bootstrap host.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);

/// DHT settings. The caller supplies the default bootstrap routers.
#[derive(Debug, Clone, Default)]
pub struct DhtConfig {
    /// UDP port, 0 for any.
    pub port: u16,
    /// Local IPv4 address to bind, `None` for all interfaces.
    pub bind: Option<IpAddr>,
    /// Bootstrap routers as `host:port`.
    pub bootstrap: Vec<String>,
    /// A routing table saved by [`DhtHandle::save_state`].
    pub state: Option<Vec<u8>>,
}

/// Handle to the running DHT node. Cheap to clone; the node stops when
/// [`DhtHandle::shutdown`] is called or every handle is dropped.
#[derive(Debug, Clone)]
pub struct DhtHandle {
    tx: mpsc::Sender<Cmd>,
    local: SocketAddr,
    nodes: Arc<AtomicUsize>,
}

enum Cmd {
    GetPeers {
        info_hash: InfoHash,
        peers: mpsc::Sender<SocketAddr>,
    },
    Announce {
        info_hash: InfoHash,
        port: u16,
        done: oneshot::Sender<()>,
    },
    AddNode(SocketAddr),
    Save(oneshot::Sender<Vec<u8>>),
    Shutdown(oneshot::Sender<()>),
}

impl DhtHandle {
    /// Binds the UDP socket (IPv4 only), loads saved state, and starts the
    /// socket task, which bootstraps from saved nodes and `cfg.bootstrap`.
    pub async fn start(cfg: DhtConfig) -> io::Result<DhtHandle> {
        let ip = match cfg.bind {
            None => Ipv4Addr::UNSPECIFIED,
            Some(IpAddr::V4(ip)) => ip,
            Some(IpAddr::V6(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the DHT is IPv4 only",
                ));
            }
        };
        let net = NetConfig {
            bind_address: Some(IpAddr::V4(ip)),
            ..NetConfig::default()
        };
        let sock = dial::udp(&net, cfg.port).await?;
        let local = sock.local_addr()?;

        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| io::Error::other(e.to_string()))?;
        let mut rand = RandomSource { seed, counter: 0 };

        let (own, saved) = match cfg.state.as_deref().map(decode_state) {
            Some(Ok((id, nodes))) => (id, nodes),
            _ => (NodeId(rand.next20()), Vec::new()),
        };

        let nodes = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = mpsc::channel(COMMAND_CHANNEL);
        let (resolved_tx, resolved_rx) = mpsc::unbounded_channel();
        let epoch = Instant::now();
        let mut actor = Actor {
            sock,
            epoch,
            own,
            table: RoutingTable::new(own, 0),
            tokens: Tokens::new(rand.next20(), 0),
            store: PeerStore::new(),
            limiter: RateLimiter::new(),
            rand,
            pending: HashMap::new(),
            next_tid: 0,
            runs: HashMap::new(),
            announces: HashMap::new(),
            next_op: 0,
            bootstrap_hosts: cfg.bootstrap,
            bootstrap_run: None,
            last_bootstrap_ms: 0,
            last_maintenance_ms: 0,
            resolved_tx,
            node_count: Arc::clone(&nodes),
            outbox: Vec::new(),
        };
        actor.bootstrap(&saved);
        tokio::spawn(actor.run(rx, resolved_rx));
        Ok(DhtHandle { tx, local, nodes })
    }

    /// Starts a `get_peers` lookup. Peers stream into the receiver, which
    /// closes when the lookup ends.
    pub async fn get_peers(&self, info_hash: InfoHash) -> mpsc::Receiver<SocketAddr> {
        let (peers, rx) = mpsc::channel(PEER_CHANNEL);
        let _ = self.tx.send(Cmd::GetPeers { info_hash, peers }).await;
        rx
    }

    /// Runs a `get_peers` lookup, then sends `announce_peer` with `port` to
    /// the closest nodes that gave a token. Returns once those have answered
    /// or timed out.
    pub async fn announce(&self, info_hash: InfoHash, port: u16) {
        let (done, rx) = oneshot::channel();
        if self
            .tx
            .send(Cmd::Announce {
                info_hash,
                port,
                done,
            })
            .await
            .is_ok()
        {
            let _ = rx.await;
        }
    }

    /// Nodes in the routing table.
    pub fn node_count(&self) -> usize {
        self.nodes.load(Ordering::Relaxed)
    }

    /// The bound UDP address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Pings `addr` (from a peer's `port` message); it joins the table if it answers.
    pub async fn add_node(&self, addr: SocketAddr) {
        let _ = self.tx.send(Cmd::AddNode(addr)).await;
    }

    /// Our id and the routing table as bencode, for `dht.dat`. Empty if the
    /// node has stopped.
    pub async fn save_state(&self) -> Vec<u8> {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(Cmd::Save(tx)).await.is_err() {
            return Vec::new();
        }
        rx.await.unwrap_or_default()
    }

    /// Stops the socket task and waits for it.
    pub async fn shutdown(&self) {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(Cmd::Shutdown(tx)).await.is_ok() {
            let _ = rx.await;
        }
    }
}

/// Secret seeded stream: SHA-1 of a getrandom seed and a counter. Used for
/// token secrets and refresh targets, so getrandom is called only once.
struct RandomSource {
    seed: [u8; 32],
    counter: u64,
}

impl RandomSource {
    fn next20(&mut self) -> [u8; 20] {
        self.counter = self.counter.wrapping_add(1);
        let mut h = Sha1::new();
        h.update(self.seed);
        h.update(self.counter.to_be_bytes());
        h.finalize().into()
    }

    fn next_u64(&mut self) -> u64 {
        let b = self.next20();
        u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    }
}

#[derive(Debug, Clone, Copy)]
enum Purpose {
    Ping,
    Router(u64),
    Lookup(u64),
    Announce(u64),
}

struct Pending {
    addr: SocketAddrV4,
    sent_ms: u64,
    purpose: Purpose,
}

struct Run {
    lookup: Lookup,
    peers: Option<mpsc::Sender<SocketAddr>>,
    announce: Option<(u16, oneshot::Sender<()>)>,
    /// Router queries (and DNS lookups) still outstanding for a bootstrap.
    waiting_routers: usize,
    started_ms: u64,
}

struct AnnounceOp {
    outstanding: usize,
    done: Option<oneshot::Sender<()>>,
}

struct Actor {
    sock: UdpSocket,
    epoch: Instant,
    own: NodeId,
    table: RoutingTable,
    tokens: Tokens,
    store: PeerStore,
    limiter: RateLimiter,
    rand: RandomSource,
    pending: HashMap<u16, Pending>,
    next_tid: u16,
    runs: HashMap<u64, Run>,
    announces: HashMap<u64, AnnounceOp>,
    next_op: u64,
    bootstrap_hosts: Vec<String>,
    bootstrap_run: Option<u64>,
    last_bootstrap_ms: u64,
    last_maintenance_ms: u64,
    resolved_tx: mpsc::UnboundedSender<(u64, Vec<SocketAddrV4>)>,
    node_count: Arc<AtomicUsize>,
    /// Datagrams queued by the sync handlers, sent by the loop.
    outbox: Vec<(Vec<u8>, SocketAddrV4)>,
}

impl Actor {
    async fn run(
        mut self,
        mut rx: mpsc::Receiver<Cmd>,
        mut resolved_rx: mpsc::UnboundedReceiver<(u64, Vec<SocketAddrV4>)>,
    ) {
        // One spare byte tells an oversized datagram apart from a full one.
        let mut buf = vec![0u8; DHT_DATAGRAM_MAX + 1];
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                r = self.sock.recv_from(&mut buf) => {
                    // Errors here are per datagram (on Windows an ICMP port
                    // unreachable surfaces as a recv error), never fatal.
                    if let Ok((n, SocketAddr::V4(from))) = r
                        && n <= DHT_DATAGRAM_MAX
                        && let Some(data) = buf.get(..n)
                    {
                        self.on_datagram(data, from);
                    }
                }
                cmd = rx.recv() => match cmd {
                    None => break,
                    Some(Cmd::Shutdown(done)) => {
                        let _ = done.send(());
                        break;
                    }
                    Some(cmd) => self.on_cmd(cmd),
                },
                Some((lid, addrs)) = resolved_rx.recv() => self.on_resolved(lid, &addrs),
                _ = tick.tick() => self.on_tick(),
            }
            for (data, to) in std::mem::take(&mut self.outbox) {
                // A failed send shows up later as a timeout.
                let _ = self.sock.send_to(&data, to).await;
            }
            self.node_count.store(self.table.len(), Ordering::Relaxed);
        }
    }

    fn now(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn next_op(&mut self) -> u64 {
        self.next_op = self.next_op.wrapping_add(1);
        self.next_op
    }

    // Commands

    fn on_cmd(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::GetPeers { info_hash, peers } => {
                self.start_run(
                    NodeId::from(info_hash),
                    LookupKind::GetPeers,
                    Some(peers),
                    None,
                );
            }
            Cmd::Announce {
                info_hash,
                port,
                done,
            } => {
                self.start_run(
                    NodeId::from(info_hash),
                    LookupKind::GetPeers,
                    None,
                    Some((port, done)),
                );
            }
            Cmd::AddNode(SocketAddr::V4(addr)) => {
                let own = self.own;
                self.send_query(addr, Query::Ping { id: own }, Purpose::Ping);
            }
            Cmd::AddNode(SocketAddr::V6(_)) => {}
            Cmd::Save(tx) => {
                let _ = tx.send(self.table.encode_state(self.now()));
            }
            Cmd::Shutdown(done) => {
                let _ = done.send(());
            }
        }
    }

    fn start_run(
        &mut self,
        target: NodeId,
        kind: LookupKind,
        peers: Option<mpsc::Sender<SocketAddr>>,
        announce: Option<(u16, oneshot::Sender<()>)>,
    ) -> u64 {
        let lid = self.next_op();
        let now = self.now();
        let mut lookup = Lookup::new(target, kind, self.own);
        lookup.add_nodes(&self.table.closest(&target, K, now));
        self.runs.insert(
            lid,
            Run {
                lookup,
                peers,
                announce,
                waiting_routers: 0,
                started_ms: now,
            },
        );
        self.drive(lid);
        lid
    }

    fn bootstrap(&mut self, seeds: &[CompactNode]) {
        let own = self.own;
        let lid = self.start_run(own, LookupKind::FindNode, None, None);
        self.bootstrap_run = Some(lid);
        self.last_bootstrap_ms = self.now();
        if let Some(run) = self.runs.get_mut(&lid) {
            run.lookup.add_nodes(seeds);
            if !self.bootstrap_hosts.is_empty() {
                run.waiting_routers += 1;
                let hosts = self.bootstrap_hosts.clone();
                let tx = self.resolved_tx.clone();
                tokio::spawn(async move {
                    let addrs = resolve(&hosts).await;
                    let _ = tx.send((lid, addrs));
                });
            }
        }
        self.drive(lid);
    }

    fn on_resolved(&mut self, lid: u64, addrs: &[SocketAddrV4]) {
        let Some(run) = self.runs.get_mut(&lid) else {
            return;
        };
        run.waiting_routers = run.waiting_routers.saturating_sub(1);
        let own = self.own;
        for addr in addrs {
            if self.send_query(
                *addr,
                Query::FindNode {
                    id: own,
                    target: own,
                },
                Purpose::Router(lid),
            ) && let Some(run) = self.runs.get_mut(&lid)
            {
                run.waiting_routers += 1;
            }
        }
        self.drive(lid);
    }

    // Lookups

    /// Sends whatever the lookup wants next; finishes it when it is done.
    fn drive(&mut self, lid: u64) {
        let now = self.now();
        let own = self.own;
        let Some(run) = self.runs.get_mut(&lid) else {
            return;
        };
        let target = run.lookup.target();
        if run.lookup.is_empty() {
            run.lookup.add_nodes(&self.table.closest(&target, K, now));
        }
        let queries = run.lookup.next_queries();
        let finished = run.waiting_routers == 0
            && run.lookup.is_done()
            && (run.lookup.queried() > 0 || now.saturating_sub(run.started_ms) >= SEED_WAIT_MS);
        let query = match run.lookup.kind() {
            LookupKind::FindNode => Query::FindNode { id: own, target },
            LookupKind::GetPeers => Query::GetPeers {
                id: own,
                info_hash: InfoHash(target.0),
            },
        };
        let mut unsent = Vec::new();
        for node in queries {
            if !self.send_query(node.addr, query.clone(), Purpose::Lookup(lid)) {
                unsent.push(node.addr);
            }
        }
        if !unsent.is_empty() {
            if let Some(run) = self.runs.get_mut(&lid) {
                for addr in unsent {
                    run.lookup.on_failure(addr);
                }
            }
            // Try other candidates on the next tick rather than recursing.
            return;
        }
        if finished {
            self.finish(lid);
        }
    }

    fn finish(&mut self, lid: u64) {
        let Some(run) = self.runs.remove(&lid) else {
            return;
        };
        if self.bootstrap_run == Some(lid) {
            self.bootstrap_run = None;
        }
        // Dropping `run.peers` closes the caller's receiver.
        let Some((port, done)) = run.announce else {
            return;
        };
        let info_hash = InfoHash(run.lookup.target().0);
        let own = self.own;
        let op = self.next_op();
        let mut outstanding = 0;
        for (node, token) in run.lookup.announce_targets() {
            let q = Query::AnnouncePeer {
                id: own,
                info_hash,
                port,
                token,
                implied_port: false,
            };
            if self.send_query(node.addr, q, Purpose::Announce(op)) {
                outstanding += 1;
            }
        }
        if outstanding == 0 {
            let _ = done.send(());
        } else {
            self.announces.insert(
                op,
                AnnounceOp {
                    outstanding,
                    done: Some(done),
                },
            );
        }
    }

    fn announce_settled(&mut self, op: u64) {
        if let Some(a) = self.announces.get_mut(&op) {
            a.outstanding = a.outstanding.saturating_sub(1);
            if a.outstanding == 0 {
                if let Some(done) = a.done.take() {
                    let _ = done.send(());
                }
                self.announces.remove(&op);
            }
        }
    }

    // Sending

    /// Sends a query and records the transaction. False if nothing was sent.
    fn send_query(&mut self, addr: SocketAddrV4, q: Query, purpose: Purpose) -> bool {
        if self.pending.len() >= PENDING_MAX || !super::valid_addr(&addr) {
            return false;
        }
        let mut tid = self.next_tid.wrapping_add(1);
        while self.pending.contains_key(&tid) {
            tid = tid.wrapping_add(1);
        }
        self.next_tid = tid;
        let msg = Message {
            t: tid.to_be_bytes().to_vec(),
            v: Some(VERSION.to_vec()),
            body: Body::Query(q),
        };
        self.outbox.push((encode(&msg), addr));
        let sent_ms = self.now();
        self.pending.insert(
            tid,
            Pending {
                addr,
                sent_ms,
                purpose,
            },
        );
        true
    }

    fn send_reply(&mut self, to: SocketAddrV4, t: Vec<u8>, body: Body) {
        let msg = Message {
            t,
            v: Some(VERSION.to_vec()),
            body,
        };
        self.outbox.push((encode(&msg), to));
    }

    fn ping_all(&mut self, nodes: Vec<CompactNode>) {
        let own = self.own;
        for n in nodes {
            self.send_query(n.addr, Query::Ping { id: own }, Purpose::Ping);
        }
    }

    // Receiving

    fn on_datagram(&mut self, data: &[u8], from: SocketAddrV4) {
        let now = self.now();
        let msg = match decode(data) {
            Ok(m) => m,
            Err(e) => {
                if let Some(reply) = query_error_reply(data, &e)
                    && self.allowed(*from.ip(), now)
                {
                    self.send_reply(from, reply.t, reply.body);
                }
                return;
            }
        };
        match msg.body {
            Body::Query(q) => {
                if self.allowed(*from.ip(), now) {
                    self.on_query(q, msg.t, from, now);
                }
            }
            Body::Response(r) => {
                if let Some(p) = self.take_pending(&msg.t, from) {
                    self.on_response(p, r, from, now);
                }
            }
            Body::Error(_) => {
                if let Some(p) = self.take_pending(&msg.t, from) {
                    self.on_failure(p.purpose, from);
                }
            }
        }
    }

    /// Loopback is exempt from the per IP limit so many local nodes can share it.
    fn allowed(&mut self, ip: Ipv4Addr, now: u64) -> bool {
        ip.is_loopback() || self.limiter.allow(ip, now)
    }

    fn take_pending(&mut self, t: &[u8], from: SocketAddrV4) -> Option<Pending> {
        let tid = u16::from_be_bytes(<[u8; 2]>::try_from(t).ok()?);
        if self.pending.get(&tid)?.addr != from {
            return None;
        }
        self.pending.remove(&tid)
    }

    fn on_query(&mut self, q: Query, t: Vec<u8>, from: SocketAddrV4, now: u64) {
        let ip = *from.ip();
        let own = self.own;
        let mine = move |r: Response| Body::Response(Response { id: own, ..r });
        let body = match &q {
            Query::Ping { .. } => mine(Response::default()),
            Query::FindNode { target, .. } => mine(Response {
                nodes: Some(self.table.closest(target, K, now)),
                ..Response::default()
            }),
            Query::GetPeers { info_hash, .. } => {
                let random = self.rand.next_u64();
                let values = self.store.peers(info_hash, now, VALUES_MAX, random);
                let token = Some(self.tokens.issue(ip));
                if values.is_empty() {
                    mine(Response {
                        nodes: Some(self.table.closest(&NodeId::from(*info_hash), K, now)),
                        token,
                        ..Response::default()
                    })
                } else {
                    mine(Response {
                        values: Some(values),
                        token,
                        ..Response::default()
                    })
                }
            }
            Query::AnnouncePeer {
                info_hash,
                port,
                token,
                implied_port,
                ..
            } => {
                let port = if *implied_port { from.port() } else { *port };
                if !self.tokens.check(ip, token, now) {
                    protocol_error("Bad token")
                } else if port == 0 {
                    protocol_error("Bad port")
                } else {
                    self.store
                        .announce(*info_hash, SocketAddrV4::new(ip, port), now);
                    mine(Response::default())
                }
            }
        };
        self.send_reply(from, t, body);
        let node = CompactNode {
            id: q.id(),
            addr: from,
        };
        if let Insert::Full { ping } = self.table.heard(node, Heard::Query, now) {
            self.ping_all(ping);
        }
    }

    fn on_response(&mut self, p: Pending, r: Response, from: SocketAddrV4, now: u64) {
        let node = CompactNode {
            id: r.id,
            addr: from,
        };
        if let Insert::Full { ping } = self.table.heard(node, Heard::Response, now) {
            self.ping_all(ping);
        }
        match p.purpose {
            Purpose::Ping => {}
            Purpose::Router(lid) => {
                if let Some(run) = self.runs.get_mut(&lid) {
                    run.waiting_routers = run.waiting_routers.saturating_sub(1);
                    if let Some(nodes) = &r.nodes {
                        run.lookup.add_nodes(nodes);
                    }
                }
                self.drive(lid);
            }
            Purpose::Lookup(lid) => {
                if let Some(run) = self.runs.get_mut(&lid) {
                    let fresh = run.lookup.on_reply(from, &r);
                    if let Some(tx) = &run.peers {
                        for peer in fresh {
                            // A full or closed receiver just misses peers.
                            let _ = tx.try_send(SocketAddr::V4(peer));
                        }
                    }
                }
                self.drive(lid);
            }
            Purpose::Announce(op) => self.announce_settled(op),
        }
    }

    fn on_failure(&mut self, purpose: Purpose, from: SocketAddrV4) {
        match purpose {
            Purpose::Ping => {}
            Purpose::Router(lid) => {
                if let Some(run) = self.runs.get_mut(&lid) {
                    run.waiting_routers = run.waiting_routers.saturating_sub(1);
                }
                self.drive(lid);
            }
            Purpose::Lookup(lid) => {
                if let Some(run) = self.runs.get_mut(&lid) {
                    run.lookup.on_failure(from);
                }
                self.drive(lid);
            }
            Purpose::Announce(op) => self.announce_settled(op),
        }
    }

    // Timers

    fn on_tick(&mut self) {
        let now = self.now();

        let expired: Vec<u16> = self
            .pending
            .iter()
            .filter(|(_, p)| now.saturating_sub(p.sent_ms) >= QUERY_TIMEOUT_MS)
            .map(|(tid, _)| *tid)
            .collect();
        for tid in expired {
            if let Some(p) = self.pending.remove(&tid) {
                self.table.failed(p.addr, now);
                self.on_failure(p.purpose, p.addr);
            }
        }

        let lids: Vec<u64> = self.runs.keys().copied().collect();
        for lid in lids {
            self.drive(lid);
        }

        if self.tokens.needs_rotation(now) {
            let secret = self.rand.next20();
            self.tokens.rotate(secret, now);
        }

        let ping = self.table.nodes_to_ping(now, PINGS_PER_TICK);
        self.ping_all(ping);

        let stale = self.table.take_stale_buckets(now);
        for idx in stale.into_iter().take(REFRESHES_PER_TICK) {
            let target = random_id_in_bucket(&self.own, idx, self.rand.next20());
            self.start_run(target, LookupKind::FindNode, None, None);
        }

        if self.bootstrap_run.is_none()
            && self.table.len() < K
            && now.saturating_sub(self.last_bootstrap_ms) >= REBOOTSTRAP_MS
        {
            self.bootstrap(&[]);
        }

        if now.saturating_sub(self.last_maintenance_ms) >= MAINTENANCE_MS {
            self.last_maintenance_ms = now;
            self.store.expire(now);
            self.limiter.prune(now);
        }
    }
}

fn protocol_error(text: &str) -> Body {
    Body::Error(ErrorBody {
        code: super::ERROR_PROTOCOL,
        message: text.as_bytes().to_vec(),
    })
}

/// Resolves `host:port` strings to IPv4 addresses. Failures are skipped.
async fn resolve(hosts: &[String]) -> Vec<SocketAddrV4> {
    let mut out = Vec::new();
    for host in hosts {
        if let Ok(Ok(addrs)) =
            tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host(host.as_str())).await
        {
            for a in addrs {
                if let SocketAddr::V4(v4) = a
                    && !out.contains(&v4)
                {
                    out.push(v4);
                }
            }
        }
    }
    out
}
