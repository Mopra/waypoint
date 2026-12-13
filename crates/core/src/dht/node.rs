//! Edge: the DHT UDP socket task.
//!
//! One tokio task owns an IPv4 socket, an IPv6 socket (BEP 32), or both, and
//! every piece of DHT state: one routing table per family, tokens, the peer
//! store, the rate limiter and running lookups. [`DhtHandle`] talks to it
//! over a channel. All protocol decisions are made by the pure code in
//! [`super`]; this file only moves bytes, keeps time and matches transaction
//! ids.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use sha1::{Digest, Sha1};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use super::{
    Body, CompactNode, ERROR_PROTOCOL, ErrorBody, Family, Heard, Insert, K, Lookup, LookupKind,
    Message, NodeId, PeerStore, QUERY_TIMEOUT_MS, Query, RateLimiter, Response, RoutingTable,
    SavedState, Tokens, Want, decode, decode_state, encode, encode_state, query_error_reply,
    random_id_in_bucket, valid_addr,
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
/// Bootstrap again this often while a table holds fewer than `K` nodes.
const REBOOTSTRAP_MS: u64 = 30_000;
/// Peer store expiry and rate limiter pruning interval.
const MAINTENANCE_MS: u64 = 30_000;
/// Questionable nodes pinged per family per tick at most.
const PINGS_PER_TICK: usize = 8;
/// Stale buckets refreshed per family per tick at most.
const REFRESHES_PER_TICK: usize = 2;
/// Peers buffered for a `get_peers` receiver; more are dropped while it is full.
const PEER_CHANNEL: usize = 512;
/// Commands buffered for the socket task.
const COMMAND_CHANNEL: usize = 64;
/// Transactions in flight at most; queries beyond that are not sent.
const PENDING_MAX: usize = 4_096;
/// DNS lookup timeout per bootstrap host.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);
/// A public IPv6 address used only to learn our own source address: a UDP
/// `connect` picks a route and sends nothing.
const ROUTE_PROBE6: SocketAddr = SocketAddr::new(
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
    53,
);

/// DHT settings. The caller supplies the default bootstrap routers.
///
/// Which families run:
/// - `bind` unset: IPv4 on all interfaces, plus IPv6 when `ipv6` is true or
///   `bind6` is set.
/// - `bind` an IPv4 address: IPv4 there, plus IPv6 only if `bind6` is set
///   (a pinned interface never leaks onto another one).
/// - `bind` an IPv6 address: IPv6 only, there.
///
/// An IPv4 socket that fails to bind fails `start`. An IPv6 socket that fails
/// next to a working IPv4 one is logged and skipped.
#[derive(Debug, Clone, Default)]
pub struct DhtConfig {
    /// UDP port for both families, 0 for any.
    pub port: u16,
    /// Local address to bind (see above), `None` for all interfaces.
    pub bind: Option<IpAddr>,
    /// Bootstrap routers as `host:port`; resolved to both A and AAAA records.
    pub bootstrap: Vec<String>,
    /// State saved by [`DhtHandle::save_state`].
    pub state: Option<Vec<u8>>,
    /// Also run the IPv6 DHT (BEP 32) when `bind` is unset.
    pub ipv6: bool,
    /// Local IPv6 address for the IPv6 DHT. Implies IPv6.
    pub bind6: Option<Ipv6Addr>,
    /// Network interface both sockets are bound to (Linux only), as in
    /// `NetConfig::bind_device`. No fallback when it cannot be bound.
    pub bind_device: Option<String>,
}

/// Handle to the running DHT node. Cheap to clone; the node stops when
/// [`DhtHandle::shutdown`] is called or every handle is dropped.
#[derive(Debug, Clone)]
pub struct DhtHandle {
    tx: mpsc::Sender<Cmd>,
    local4: Option<SocketAddr>,
    local6: Option<SocketAddr>,
    counts: [Arc<AtomicUsize>; 2],
}

enum Cmd {
    GetPeers {
        info_hash: InfoHash,
        peers: mpsc::Sender<SocketAddr>,
    },
    Announce {
        info_hash: InfoHash,
        port: u16,
        // Completion is signalled by dropping every clone.
        done: mpsc::Sender<()>,
    },
    AddNode(SocketAddr),
    Save(oneshot::Sender<Vec<u8>>),
    Shutdown(oneshot::Sender<()>),
}

impl DhtHandle {
    /// Binds the sockets (see [`DhtConfig`]), loads saved state, and starts
    /// the socket task, which bootstraps each family from its saved nodes and
    /// `cfg.bootstrap`.
    pub async fn start(cfg: DhtConfig) -> io::Result<DhtHandle> {
        let (bind4, bind6) = match cfg.bind {
            None => (
                Some(Ipv4Addr::UNSPECIFIED),
                (cfg.ipv6 || cfg.bind6.is_some()).then_some(cfg.bind6),
            ),
            Some(IpAddr::V4(ip)) => (Some(ip), cfg.bind6.map(Some)),
            Some(IpAddr::V6(ip)) => (None, Some(Some(ip))),
        };
        let dev = cfg.bind_device.as_deref();
        let sock4 = match bind4 {
            Some(ip) => Some(bind(IpAddr::V4(ip), cfg.port, dev).await?),
            None => None,
        };
        let sock6 = match bind6 {
            Some(ip) => match bind_v6(ip, cfg.port, dev).await {
                Ok(s) => Some(s),
                Err(e) if sock4.is_some() => {
                    eprintln!("waypoint: DHT runs IPv4 only, the IPv6 socket failed: {e}");
                    None
                }
                Err(e) => return Err(e),
            },
            None => None,
        };
        let local4 = sock4.as_ref().map(UdpSocket::local_addr).transpose()?;
        let local6 = sock6.as_ref().map(UdpSocket::local_addr).transpose()?;

        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| io::Error::other(e.to_string()))?;
        let mut rand = RandomSource { seed, counter: 0 };

        let saved = match cfg.state.as_deref().map(decode_state) {
            Some(Ok(s)) => s,
            _ => SavedState {
                id: NodeId(rand.next20()),
                nodes: Vec::new(),
                nodes6: Vec::new(),
            },
        };
        let own = saved.id;
        let counts = [Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0))];
        let fam = |sock: Option<UdpSocket>, family: Family, count: &Arc<AtomicUsize>| {
            sock.map(|s| Fam {
                sock: Arc::new(s),
                table: RoutingTable::new(own, family, 0),
                bootstrap_run: None,
                last_bootstrap_ms: 0,
                count: Arc::clone(count),
            })
        };
        let [count4, count6] = &counts;
        let (tx, rx) = mpsc::channel(COMMAND_CHANNEL);
        let (resolved_tx, resolved_rx) = mpsc::unbounded_channel();
        let mut actor = Actor {
            fams: [
                fam(sock4, Family::V4, count4),
                fam(sock6, Family::V6, count6),
            ],
            epoch: Instant::now(),
            own,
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
            last_maintenance_ms: 0,
            resolved_tx,
            outbox: Vec::new(),
        };
        actor.bootstrap(Family::V4, &saved.nodes);
        actor.bootstrap(Family::V6, &saved.nodes6);
        tokio::spawn(actor.run(rx, resolved_rx));
        Ok(DhtHandle {
            tx,
            local4,
            local6,
            counts,
        })
    }

    /// Starts a `get_peers` lookup in every running family. Peers from all of
    /// them stream into the receiver, which closes when the last lookup ends.
    pub async fn get_peers(&self, info_hash: InfoHash) -> mpsc::Receiver<SocketAddr> {
        let (peers, rx) = mpsc::channel(PEER_CHANNEL);
        let _ = self.tx.send(Cmd::GetPeers { info_hash, peers }).await;
        rx
    }

    /// In every running family: a `get_peers` lookup, then `announce_peer`
    /// with `port` to the closest nodes that gave a token. Returns once those
    /// have answered or timed out.
    pub async fn announce(&self, info_hash: InfoHash, port: u16) {
        let (done, mut rx) = mpsc::channel(1);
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
            let _ = rx.recv().await;
        }
    }

    /// Nodes in both routing tables.
    pub fn node_count(&self) -> usize {
        self.node_count_v4() + self.node_count_v6()
    }

    /// Nodes in the IPv4 routing table.
    pub fn node_count_v4(&self) -> usize {
        self.counts[0].load(Ordering::Relaxed)
    }

    /// Nodes in the IPv6 routing table.
    pub fn node_count_v6(&self) -> usize {
        self.counts[1].load(Ordering::Relaxed)
    }

    /// The bound IPv4 address, or the IPv6 one when IPv4 is not running.
    pub fn local_addr(&self) -> SocketAddr {
        self.local4
            .or(self.local6)
            .unwrap_or(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
    }

    /// The bound IPv4 address, if the IPv4 DHT runs.
    pub fn local_addr_v4(&self) -> Option<SocketAddr> {
        self.local4
    }

    /// The bound IPv6 address, if the IPv6 DHT runs.
    pub fn local_addr_v6(&self) -> Option<SocketAddr> {
        self.local6
    }

    /// Pings `addr` (from a peer's `port` message); it joins the table of its
    /// family if it answers.
    pub async fn add_node(&self, addr: SocketAddr) {
        let _ = self.tx.send(Cmd::AddNode(addr)).await;
    }

    /// Our id and both routing tables as bencode, for `dht.dat`. Empty if
    /// the node has stopped.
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

async fn bind(ip: IpAddr, port: u16, device: Option<&str>) -> io::Result<UdpSocket> {
    let net = NetConfig {
        bind_address: Some(ip),
        bind_device: device.map(str::to_owned),
        ..NetConfig::default()
    };
    dial::udp(&net, port).await
}

/// Binds the IPv6 socket. Without an explicit address it tries `[::]`; on
/// systems where `[::]` also covers IPv4 (Linux by default) that clashes with
/// the IPv4 socket on a fixed port, so it falls back to our global IPv6
/// address, which BEP 32 recommends anyway. tokio cannot set `IPV6_V6ONLY`
/// without another crate.
async fn bind_v6(ip: Option<Ipv6Addr>, port: u16, device: Option<&str>) -> io::Result<UdpSocket> {
    if let Some(ip) = ip {
        return bind(IpAddr::V6(ip), port, device).await;
    }
    match bind(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port, device).await {
        Err(e) if e.kind() == io::ErrorKind::AddrInUse => match global_v6(device).await {
            Some(ip) => bind(IpAddr::V6(ip), port, device).await,
            None => Err(e),
        },
        r => r,
    }
}

/// Our global IPv6 source address, if the host has a route to the internet.
async fn global_v6(device: Option<&str>) -> Option<Ipv6Addr> {
    let probe = bind(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0, device)
        .await
        .ok()?;
    probe.connect(ROUTE_PROBE6).await.ok()?;
    match probe.local_addr().ok()?.ip() {
        IpAddr::V6(ip)
            if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_unicast_link_local() =>
        {
            Some(ip)
        }
        _ => None,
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
    addr: SocketAddr,
    sent_ms: u64,
    purpose: Purpose,
}

struct Run {
    lookup: Lookup,
    peers: Option<mpsc::Sender<SocketAddr>>,
    announce: Option<(u16, mpsc::Sender<()>)>,
    /// Router queries (and DNS lookups) still outstanding for a bootstrap.
    waiting_routers: usize,
    started_ms: u64,
}

struct AnnounceOp {
    outstanding: usize,
    // Dropped when the last reply or timeout arrives.
    _done: mpsc::Sender<()>,
}

/// Per family state.
struct Fam {
    sock: Arc<UdpSocket>,
    table: RoutingTable,
    bootstrap_run: Option<u64>,
    last_bootstrap_ms: u64,
    count: Arc<AtomicUsize>,
}

struct Actor {
    fams: [Option<Fam>; 2],
    epoch: Instant,
    own: NodeId,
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
    last_maintenance_ms: u64,
    resolved_tx: mpsc::UnboundedSender<(u64, Vec<SocketAddr>)>,
    /// Datagrams queued by the sync handlers, sent by the loop.
    outbox: Vec<(Vec<u8>, SocketAddr)>,
}

const FAMILIES: [Family; 2] = [Family::V4, Family::V6];

async fn recv_opt(sock: Option<&UdpSocket>, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
    match sock {
        Some(s) => s.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

impl Actor {
    async fn run(
        mut self,
        mut rx: mpsc::Receiver<Cmd>,
        mut resolved_rx: mpsc::UnboundedReceiver<(u64, Vec<SocketAddr>)>,
    ) {
        let socks = FAMILIES.map(|f| self.fam(f).map(|x| Arc::clone(&x.sock)));
        let [s4, s6] = &socks;
        // One spare byte tells an oversized datagram apart from a full one.
        let mut buf4 = vec![0u8; DHT_DATAGRAM_MAX + 1];
        let mut buf6 = vec![0u8; DHT_DATAGRAM_MAX + 1];
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            // Receive errors are per datagram (on Windows an ICMP port
            // unreachable surfaces as one), never fatal.
            tokio::select! {
                r = recv_opt(s4.as_deref(), &mut buf4) => {
                    if let Ok((n, from)) = r {
                        self.on_recv(buf4.get(..n), from);
                    }
                }
                r = recv_opt(s6.as_deref(), &mut buf6) => {
                    if let Ok((n, from)) = r {
                        self.on_recv(buf6.get(..n), from);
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
                let sock = if to.is_ipv4() { s4 } else { s6 };
                if let Some(sock) = sock {
                    // A failed send shows up later as a timeout.
                    let _ = sock.send_to(&data, to).await;
                }
            }
            for f in self.fams.iter().flatten() {
                f.count.store(f.table.len(), Ordering::Relaxed);
            }
        }
    }

    fn fam(&self, family: Family) -> Option<&Fam> {
        self.fams.get(family.index()).and_then(Option::as_ref)
    }

    fn fam_mut(&mut self, family: Family) -> Option<&mut Fam> {
        self.fams.get_mut(family.index()).and_then(Option::as_mut)
    }

    fn now(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn next_op(&mut self) -> u64 {
        self.next_op = self.next_op.wrapping_add(1);
        self.next_op
    }

    fn closest(&self, family: Family, target: &NodeId, now: u64) -> Option<Vec<CompactNode>> {
        self.fam(family).map(|f| f.table.closest(target, K, now))
    }

    // Commands

    fn on_cmd(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::GetPeers { info_hash, peers } => {
                for f in FAMILIES {
                    let target = NodeId::from(info_hash);
                    self.start_run(target, LookupKind::GetPeers, f, Some(peers.clone()), None);
                }
            }
            Cmd::Announce {
                info_hash,
                port,
                done,
            } => {
                for f in FAMILIES {
                    let target = NodeId::from(info_hash);
                    let announce = Some((port, done.clone()));
                    self.start_run(target, LookupKind::GetPeers, f, None, announce);
                }
            }
            Cmd::AddNode(addr) => {
                let own = self.own;
                self.send_query(addr, Query::Ping { id: own }, Purpose::Ping);
            }
            Cmd::Save(tx) => {
                let now = self.now();
                let nodes = |f: Option<&Fam>| f.map(|f| f.table.nodes_for_save(now));
                let state = SavedState {
                    id: self.own,
                    nodes: nodes(self.fam(Family::V4)).unwrap_or_default(),
                    nodes6: nodes(self.fam(Family::V6)).unwrap_or_default(),
                };
                let _ = tx.send(encode_state(&state));
            }
            Cmd::Shutdown(done) => {
                let _ = done.send(());
            }
        }
    }

    /// Starts a lookup in `family`. `None` (dropping the senders) when that
    /// family is not running.
    fn start_run(
        &mut self,
        target: NodeId,
        kind: LookupKind,
        family: Family,
        peers: Option<mpsc::Sender<SocketAddr>>,
        announce: Option<(u16, mpsc::Sender<()>)>,
    ) -> Option<u64> {
        let now = self.now();
        let seeds = self.closest(family, &target, now)?;
        let lid = self.next_op();
        let mut lookup = Lookup::new(target, kind, family, self.own);
        lookup.add_nodes(&seeds);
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
        Some(lid)
    }

    fn bootstrap(&mut self, family: Family, seeds: &[CompactNode]) {
        let own = self.own;
        let now = self.now();
        let Some(lid) = self.start_run(own, LookupKind::FindNode, family, None, None) else {
            return;
        };
        if let Some(f) = self.fam_mut(family) {
            f.bootstrap_run = Some(lid);
            f.last_bootstrap_ms = now;
        }
        // Nodes of the other family can tell us about ours (BEP 32 allows
        // the occasional cross family request to recover a table).
        let helpers = match self.other(family) {
            Some(other) => self.closest(other, &own, now).unwrap_or_default(),
            None => Vec::new(),
        };
        let want = Some(Want { n4: true, n6: true });
        for h in helpers.iter().take(3) {
            let q = Query::FindNode {
                id: own,
                target: own,
                want,
            };
            if self.send_query(h.addr, q, Purpose::Router(lid))
                && let Some(run) = self.runs.get_mut(&lid)
            {
                run.waiting_routers += 1;
            }
        }
        let hosts = self.bootstrap_hosts.clone();
        if let Some(run) = self.runs.get_mut(&lid) {
            run.lookup.add_nodes(seeds);
            if !hosts.is_empty() {
                run.waiting_routers += 1;
                let tx = self.resolved_tx.clone();
                tokio::spawn(async move {
                    let addrs = resolve(&hosts, family).await;
                    let _ = tx.send((lid, addrs));
                });
            }
        }
        self.drive(lid);
    }

    fn on_resolved(&mut self, lid: u64, addrs: &[SocketAddr]) {
        let Some(run) = self.runs.get_mut(&lid) else {
            return;
        };
        run.waiting_routers = run.waiting_routers.saturating_sub(1);
        let own = self.own;
        // BEP 32: while bootstrapping, ask for both families' nodes.
        let want = Some(Want {
            n4: self.fam(Family::V4).is_some(),
            n6: self.fam(Family::V6).is_some(),
        });
        for addr in addrs {
            let q = Query::FindNode {
                id: own,
                target: own,
                want,
            };
            if self.send_query(*addr, q, Purpose::Router(lid))
                && let Some(run) = self.runs.get_mut(&lid)
            {
                run.waiting_routers += 1;
            }
        }
        self.drive(lid);
    }

    /// Adds nodes to `family`'s running bootstrap lookup, if any.
    /// Without one, and while the table is short of `K` nodes, pings a few
    /// of them so the ones that answer join the table.
    fn feed_bootstrap(&mut self, family: Family, nodes: &[CompactNode]) {
        let Some(f) = self.fam(family) else {
            return;
        };
        match f.bootstrap_run {
            Some(lid) => {
                if let Some(run) = self.runs.get_mut(&lid) {
                    run.lookup.add_nodes(nodes);
                }
                self.drive(lid);
            }
            None if f.table.len() < K => {
                let own = self.own;
                let fresh: Vec<SocketAddr> = nodes
                    .iter()
                    .filter(|n| Family::of(&n.addr) == family && f.table.get(&n.id).is_none())
                    .take(K)
                    .map(|n| n.addr)
                    .collect();
                for addr in fresh {
                    self.send_query(addr, Query::Ping { id: own }, Purpose::Ping);
                }
            }
            None => {}
        }
    }

    /// The other family, if it runs.
    fn other(&self, family: Family) -> Option<Family> {
        let other = match family {
            Family::V4 => Family::V6,
            Family::V6 => Family::V4,
        };
        self.fam(other).map(|_| other)
    }

    /// BEP 32: a dual stack node asks for both node lists while
    /// bootstrapping, and only for its own family otherwise.
    fn want_for(&self, lid: u64, family: Family) -> Option<Want> {
        let bootstrapping = self.fam(family).and_then(|f| f.bootstrap_run) == Some(lid);
        (bootstrapping && self.other(family).is_some()).then_some(Want { n4: true, n6: true })
    }

    // Lookups

    /// Sends whatever the lookup wants next; finishes it when it is done.
    fn drive(&mut self, lid: u64) {
        let now = self.now();
        let own = self.own;
        let Some(run) = self.runs.get(&lid) else {
            return;
        };
        let target = run.lookup.target();
        let family = run.lookup.family();
        let seeds = if run.lookup.is_empty() {
            self.closest(family, &target, now).unwrap_or_default()
        } else {
            Vec::new()
        };
        let Some(run) = self.runs.get_mut(&lid) else {
            return;
        };
        run.lookup.add_nodes(&seeds);
        let queries = run.lookup.next_queries();
        let finished = run.waiting_routers == 0
            && run.lookup.is_done()
            && (run.lookup.queried() > 0 || now.saturating_sub(run.started_ms) >= SEED_WAIT_MS);
        let kind = run.lookup.kind();
        let want = self.want_for(lid, family);
        let query = match kind {
            LookupKind::FindNode => Query::FindNode {
                id: own,
                target,
                want,
            },
            LookupKind::GetPeers => Query::GetPeers {
                id: own,
                info_hash: InfoHash(target.0),
                want,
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
        let family = run.lookup.family();
        if let Some(f) = self.fam_mut(family)
            && f.bootstrap_run == Some(lid)
        {
            f.bootstrap_run = None;
        }
        // Dropping `run.peers` closes the caller's receiver once every
        // family's lookup is over.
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
        if outstanding > 0 {
            self.announces.insert(
                op,
                AnnounceOp {
                    outstanding,
                    _done: done,
                },
            );
        }
    }

    fn announce_settled(&mut self, op: u64) {
        if let Some(a) = self.announces.get_mut(&op) {
            a.outstanding = a.outstanding.saturating_sub(1);
            if a.outstanding == 0 {
                self.announces.remove(&op);
            }
        }
    }

    // Sending

    /// Sends a query and records the transaction. False if nothing was sent.
    fn send_query(&mut self, addr: SocketAddr, q: Query, purpose: Purpose) -> bool {
        if self.pending.len() >= PENDING_MAX
            || !valid_addr(&addr)
            || self.fam(Family::of(&addr)).is_none()
        {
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

    fn send_reply(&mut self, to: SocketAddr, t: Vec<u8>, body: Body) {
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

    fn on_recv(&mut self, data: Option<&[u8]>, from: SocketAddr) {
        let Some(data) = data.filter(|d| d.len() <= DHT_DATAGRAM_MAX) else {
            return;
        };
        // A dual stack `[::]` socket may see IPv4 traffic as mapped
        // addresses; IPv4 belongs to the IPv4 socket.
        if let SocketAddr::V6(a) = from
            && a.ip().to_ipv4_mapped().is_some()
        {
            return;
        }
        self.on_datagram(data, from);
    }

    fn on_datagram(&mut self, data: &[u8], from: SocketAddr) {
        let now = self.now();
        let msg = match decode(data) {
            Ok(m) => m,
            Err(e) => {
                if let Some(reply) = query_error_reply(data, &e)
                    && self.allowed(from.ip(), now)
                {
                    self.send_reply(from, reply.t, reply.body);
                }
                return;
            }
        };
        match msg.body {
            Body::Query(q) => {
                if self.allowed(from.ip(), now) {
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

    /// Loopback is exempt from the per source limit so many local nodes can share it.
    fn allowed(&mut self, ip: IpAddr, now: u64) -> bool {
        ip.is_loopback() || self.limiter.allow(ip, now)
    }

    fn take_pending(&mut self, t: &[u8], from: SocketAddr) -> Option<Pending> {
        let tid = u16::from_be_bytes(<[u8; 2]>::try_from(t).ok()?);
        if self.pending.get(&tid)?.addr != from {
            return None;
        }
        self.pending.remove(&tid)
    }

    fn on_query(&mut self, q: Query, t: Vec<u8>, from: SocketAddr, now: u64) {
        let family = Family::of(&from);
        let ip = from.ip();
        let own = self.own;
        let want = Want::resolve(q.want(), family);
        let mine = move |r: Response| Body::Response(Response { id: own, ..r });
        let node_lists = |this: &Self, target: &NodeId| Response {
            nodes: if want.n4 {
                this.closest(Family::V4, target, now)
            } else {
                None
            },
            nodes6: if want.n6 {
                this.closest(Family::V6, target, now)
            } else {
                None
            },
            ..Response::default()
        };
        let body = match &q {
            Query::Ping { .. } => mine(Response::default()),
            Query::FindNode { target, .. } => mine(node_lists(self, target)),
            Query::GetPeers { info_hash, .. } => {
                let random = self.rand.next_u64();
                let values = self
                    .store
                    .peers(info_hash, family, now, family.values_max(), random);
                let token = Some(self.tokens.issue(ip));
                if values.is_empty() {
                    mine(Response {
                        token,
                        ..node_lists(self, &NodeId::from(*info_hash))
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
                        .announce(*info_hash, SocketAddr::new(ip, port), now);
                    mine(Response::default())
                }
            }
        };
        self.send_reply(from, t, body);
        let node = CompactNode {
            id: q.id(),
            addr: from,
        };
        if let Some(f) = self.fam_mut(family)
            && let Insert::Full { ping } = f.table.heard(node, Heard::Query, now)
        {
            self.ping_all(ping);
        }
    }

    fn on_response(&mut self, p: Pending, r: Response, from: SocketAddr, now: u64) {
        let family = Family::of(&from);
        let node = CompactNode {
            id: r.id,
            addr: from,
        };
        if let Some(f) = self.fam_mut(family)
            && let Insert::Full { ping } = f.table.heard(node, Heard::Response, now)
        {
            self.ping_all(ping);
        }
        match p.purpose {
            Purpose::Ping => {}
            Purpose::Router(lid) => {
                if let Some(run) = self.runs.get_mut(&lid) {
                    run.waiting_routers = run.waiting_routers.saturating_sub(1);
                }
                // Routers were asked for both families: feed each bootstrap.
                if let Some(nodes) = &r.nodes {
                    self.feed_bootstrap(Family::V4, nodes);
                }
                if let Some(nodes6) = &r.nodes6 {
                    self.feed_bootstrap(Family::V6, nodes6);
                }
                self.drive(lid);
            }
            Purpose::Lookup(lid) => {
                if let Some(run) = self.runs.get_mut(&lid) {
                    let fresh = run.lookup.on_reply(from, &r);
                    if let Some(tx) = &run.peers {
                        for peer in fresh {
                            // A full or closed receiver just misses peers.
                            let _ = tx.try_send(peer);
                        }
                    }
                }
                // A bootstrap lookup asked for both lists: pass on the other one.
                if self.want_for(lid, family).is_some() {
                    match family {
                        Family::V4 => {
                            self.feed_bootstrap(Family::V6, r.nodes6.as_deref().unwrap_or(&[]))
                        }
                        Family::V6 => {
                            self.feed_bootstrap(Family::V4, r.nodes.as_deref().unwrap_or(&[]))
                        }
                    }
                }
                self.drive(lid);
            }
            Purpose::Announce(op) => self.announce_settled(op),
        }
    }

    fn on_failure(&mut self, purpose: Purpose, from: SocketAddr) {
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
                if let Some(f) = self.fam_mut(Family::of(&p.addr)) {
                    f.table.failed(p.addr, now);
                }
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

        for family in FAMILIES {
            let Some(f) = self.fam_mut(family) else {
                continue;
            };
            let ping = f.table.nodes_to_ping(now, PINGS_PER_TICK);
            let stale = f.table.take_stale_buckets(now);
            let rebootstrap = f.bootstrap_run.is_none()
                && f.table.len() < K
                && now.saturating_sub(f.last_bootstrap_ms) >= REBOOTSTRAP_MS;
            self.ping_all(ping);
            for idx in stale.into_iter().take(REFRESHES_PER_TICK) {
                let target = random_id_in_bucket(&self.own, idx, self.rand.next20());
                self.start_run(target, LookupKind::FindNode, family, None, None);
            }
            if rebootstrap {
                self.bootstrap(family, &[]);
            }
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
        code: ERROR_PROTOCOL,
        message: text.as_bytes().to_vec(),
    })
}

/// Resolves `host:port` strings to addresses of `family`. Failures are skipped.
async fn resolve(hosts: &[String], family: Family) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for host in hosts {
        if let Ok(Ok(addrs)) =
            tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host(host.as_str())).await
        {
            for a in addrs {
                if Family::of(&a) == family && !out.contains(&a) {
                    out.push(a);
                }
            }
        }
    }
    out
}
