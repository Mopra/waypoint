//! Edge: the session task. Owns all torrent tasks and publishes snapshots.
//!
//! # Public API (the contract `app`, the daemon and tests build on)
//!
//! - [`Engine::start`] spawns the session task on the current tokio runtime and
//!   returns an [`EngineHandle`]. [`Engine::start_with`] takes extra
//!   [`EngineOptions`] (tests and benchmarks).
//! - [`EngineHandle`] is cheap to clone. [`EngineHandle::snapshot`] returns the
//!   latest immutable [`Snapshot`] (a `tokio::sync::watch` channel); queries read
//!   only that. [`EngineHandle::send`] sends one [`EngineCommand`] over a bounded
//!   `mpsc` channel ([`COMMAND_QUEUE`]) and waits for the engine's answer.
//! - Read your writes: when `send` returns `Ok`, a snapshot that reflects the
//!   change has already been published.
//! - After [`EngineCommand::Shutdown`] is answered the task saves state and
//!   exits; [`EngineHandle::stopped`] resolves when it is gone, and later
//!   `send` calls fail with [`EngineError::Stopped`].
//! - Rules (paths, ids, gates, ranges) are checked in `app` before a command is
//!   sent. The engine trusts its input, except that it refuses duplicates and
//!   unknown ids.
//!
//! # Inside
//!
//! One session task (this file), one task per torrent (`torrent.rs`), one per
//! peer connection (`peer::conn`), a TCP and a uTP accept loop
//! (`listener.rs`), and one DHT node. The session holds settings and the
//! session wide parts in [`Shared`]; torrents publish a plain status, and
//! [`build_snapshot`] turns all of them into the one [`Snapshot`].
//!
//! Settings applied live: rate limits, encryption (new connections), privacy
//! and seed ratio, DHT on or off. Applied at the next start: listen port, bind
//! address, proxy, transport, download root (new torrents use the new root).

mod connect;
pub mod listener;
pub mod resume;
pub mod torrent;

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::app::model::{
    Encryption, FileInfo, LoadedSource, PeerFlags, PeerInfo, PeerTransport, Privacy, SessionStats,
    SettingChange, Settings, Snapshot, SwarmText, TorrentDetail, TorrentId, TorrentState,
    TorrentSummary, TorrentView, TrackerInfo, Transport, join_path,
};
use crate::dht::node::{DhtConfig, DhtHandle};
use crate::id::{InfoHash, PeerId, hex_encode};
use crate::limits::{self, TORRENT_FILE_MAX};
use crate::magnet;
use crate::metainfo;
use crate::net::dial::NetConfig;
use crate::net::socks5::ProxyConfig;
use crate::peer::conn::{Clock, RateLimits};
use crate::peer::mse::EncryptionPolicy;
pub use crate::storage::FilePriority;
use crate::tracker::client::TrackerClient;
use crate::utp::socket::UtpSocket;

use torrent::{Setup, Torrent, TorrentCmd, TorrentStatus};

/// Capacity of the command channel. Senders wait when it is full.
pub const COMMAND_QUEUE: usize = 64;
/// How often the session publishes a fresh snapshot while things change.
const SNAPSHOT_INTERVAL: Duration = Duration::from_millis(300);
/// How often the DHT routing table is saved.
const DHT_SAVE_INTERVAL: Duration = Duration::from_secs(600);
/// Commands queued to one torrent.
const TORRENT_QUEUE: usize = 64;

/// What the engine needs to start.
#[derive(Clone, Debug)]
pub struct EngineConfig {
    /// Initial settings. `download_root` must be absolute.
    pub settings: Settings,
    /// Data directory: torrent copies, resume data, DHT state (PLAN 3.5).
    pub data_dir: PathBuf,
    /// Where settings are saved after a change. `None` keeps them in memory.
    pub config_file: Option<PathBuf>,
}

/// Outbound transport choice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum OutTransport {
    /// uTP first with a short timeout, then TCP.
    #[default]
    Both,
    /// TCP only.
    Tcp,
    /// uTP only (tests and benchmarks).
    Utp,
}

/// Extra start options, mostly for tests and benchmarks.
#[derive(Clone, Debug, Default)]
pub struct EngineOptions {
    /// Overrides the `transport` setting.
    pub transport: Option<OutTransport>,
    /// Plaintext peer connections only, never MSE (benchmarks and tests;
    /// overrides the encryption setting).
    pub plaintext: bool,
}

/// One torrent or all of them. Ids are already resolved by `app`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selection {
    /// Every torrent.
    All,
    /// One torrent.
    One(TorrentId),
}

/// A state change, already validated by `app::commands`.
#[derive(Debug)]
pub enum EngineCommand {
    /// Add a parsed torrent. `subdir` is relative and sanitised; the torrent is
    /// stored in `download_root/subdir`. Fails with `AlreadyExists` for a duplicate.
    Add {
        /// The parsed source.
        source: LoadedSource,
        /// Relative, sanitised subdirectory of the download root.
        subdir: Option<PathBuf>,
        /// Add without starting.
        paused: bool,
    },
    /// Pause.
    Pause(Selection),
    /// Resume.
    Resume(Selection),
    /// Remove, optionally deleting the files.
    Remove {
        /// The torrent.
        id: TorrentId,
        /// Delete downloaded files too.
        delete_data: bool,
    },
    /// Hash the torrent's data again.
    Recheck(TorrentId),
    /// Apply validated setting changes, in order, then save them.
    ChangeSettings(Vec<SettingChange>),
    /// Set the download priority of files by index. Indexes are checked by
    /// `app`; files not named keep their priority.
    SetFilePriorities {
        /// The torrent.
        id: TorrentId,
        /// `(file index, priority)` pairs.
        files: Vec<(usize, FilePriority)>,
    },
    /// Add peer addresses to a torrent's address book and try them now.
    AddPeers {
        /// The torrent.
        id: TorrentId,
        /// Peer addresses.
        peers: Vec<SocketAddr>,
    },
    /// Save state, announce `stopped`, exit.
    Shutdown,
}

/// Why the engine refused or failed a command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EngineError {
    /// The engine task has exited.
    Stopped,
    /// No torrent with this id.
    NotFound(TorrentId),
    /// A torrent with this id is already in the session.
    AlreadyExists(TorrentId),
    /// Anything else, with a message written by us.
    Failed(String),
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stopped => f.write_str("the engine has stopped"),
            Self::NotFound(id) => write!(f, "no torrent {id}"),
            Self::AlreadyExists(id) => write!(f, "torrent {id} is already added"),
            Self::Failed(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for EngineError {}

type Envelope = (EngineCommand, oneshot::Sender<Result<(), EngineError>>);

/// The engine's entry point.
pub struct Engine;

impl Engine {
    /// Spawns the session task and returns its handle. Must run inside a tokio
    /// runtime. Fails if the data directory cannot be created or nothing can
    /// listen (with a bind address that cannot be bound, for example).
    pub async fn start(cfg: EngineConfig) -> io::Result<EngineHandle> {
        Self::start_with(cfg, EngineOptions::default()).await
    }

    /// [`Engine::start`] with extra options.
    pub async fn start_with(cfg: EngineConfig, opts: EngineOptions) -> io::Result<EngineHandle> {
        tokio::fs::create_dir_all(&cfg.data_dir).await?;
        let (tx, rx) = mpsc::channel(COMMAND_QUEUE);
        let mut session = Session::new(cfg, opts).await?;
        session.load_saved().await;
        let (snap_tx, snap_rx) = watch::channel(Arc::new(session.build()));
        tokio::spawn(async move { session.run(rx, snap_tx).await });
        Ok(EngineHandle {
            tx,
            snapshot: snap_rx,
        })
    }
}

/// A cheap, cloneable handle to a running engine.
#[derive(Clone, Debug)]
pub struct EngineHandle {
    tx: mpsc::Sender<Envelope>,
    snapshot: watch::Receiver<Arc<Snapshot>>,
}

impl EngineHandle {
    /// The latest published snapshot. Never blocks.
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.snapshot.borrow().clone()
    }

    /// A receiver that wakes on every new snapshot, for watchers.
    pub fn subscribe(&self) -> watch::Receiver<Arc<Snapshot>> {
        self.snapshot.clone()
    }

    /// Sends one command and waits for its result. When it returns `Ok`, a
    /// snapshot reflecting the change is already published.
    pub async fn send(&self, cmd: EngineCommand) -> Result<(), EngineError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send((cmd, reply_tx))
            .await
            .map_err(|_| EngineError::Stopped)?;
        reply_rx.await.map_err(|_| EngineError::Stopped)?
    }

    /// Resolves once the engine task has exited.
    pub async fn stopped(&self) {
        let mut rx = self.snapshot.clone();
        while rx.changed().await.is_ok() {}
    }
}

/// Reads a local .torrent file, refusing anything over
/// [`TORRENT_FILE_MAX`](crate::limits::TORRENT_FILE_MAX) or not a regular file.
pub async fn read_torrent_file(path: &Path) -> io::Result<Vec<u8>> {
    let file = tokio::fs::File::open(path).await?;
    let meta = file.metadata().await?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let too_big = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "file is larger than the .torrent size cap",
        )
    };
    if meta.len() > TORRENT_FILE_MAX as u64 {
        return Err(too_big());
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(TORRENT_FILE_MAX as u64 + 1)
        .read_to_end(&mut buf)
        .await?;
    if buf.len() > TORRENT_FILE_MAX {
        return Err(too_big());
    }
    Ok(buf)
}

/// A fresh IPC token: 32 bytes from the OS random source, as 64 hex characters.
pub fn new_ipc_token() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(hex_encode(&bytes))
}

/// Writes `bytes` to `path` through a synced temp file and a rename.
pub async fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let (p, b) = (path.to_path_buf(), bytes.to_vec());
    tokio::task::spawn_blocking(move || resume::write_synced(&p, &b))
        .await
        .map_err(io::Error::other)?
}

// Session wide state

/// What every torrent task and connection shares.
pub(crate) struct Shared {
    pub(crate) clock: Clock,
    pub(crate) peer_id: PeerId,
    pub(crate) data_dir: PathBuf,
    pub(crate) listen_port: u16,
    pub(crate) limits: Arc<RateLimits>,
    pub(crate) peers_total: AtomicUsize,
    per_ip: Mutex<HashMap<IpAddr, usize>>,
    /// File paths in use, by torrent (see [`Shared::claim_paths`]).
    claims: Mutex<HashMap<String, InfoHash>>,
    pub(crate) piece_mem: AtomicUsize,
    pub(crate) utp: Option<UtpSocket>,
    pub(crate) tracker_key: u32,
    settings: RwLock<Settings>,
    net: NetConfig,
    transport: OutTransport,
    pub(crate) plaintext: bool,
    tracker: Arc<TrackerClient>,
    dht: RwLock<Option<DhtHandle>>,
    registry: RwLock<HashMap<InfoHash, mpsc::Sender<TorrentCmd>>>,
    failures: Mutex<BTreeMap<&'static str, u64>>,
    /// Why the network cannot be used at all (a bind address or device that
    /// could not be bound at start), shown with every torrent.
    pub(crate) net_error: Option<String>,
    /// Some peer reached us this session (the listen port is reachable).
    pub(crate) incoming_seen: std::sync::atomic::AtomicBool,
}

impl Shared {
    pub(crate) fn settings(&self) -> Settings {
        self.settings
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn net(&self) -> NetConfig {
        self.net.clone()
    }

    pub(crate) fn out_transport(&self) -> OutTransport {
        self.transport
    }

    /// The MSE policy for new connections. Strict privacy forces `Require`.
    pub(crate) fn policy(&self) -> EncryptionPolicy {
        if self.plaintext {
            return EncryptionPolicy::Prefer;
        }
        let s = self.settings.read().unwrap_or_else(PoisonError::into_inner);
        match (s.encryption, s.privacy) {
            (_, Privacy::Strict) | (Encryption::Require, _) => EncryptionPolicy::Require,
            (Encryption::Prefer, _) => EncryptionPolicy::Prefer,
        }
    }

    /// `(strict privacy, proxy set)`.
    pub(crate) fn privacy_flags(&self) -> (bool, bool) {
        let strict = self
            .settings
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .privacy
            == Privacy::Strict;
        (strict, self.net.proxy.is_some())
    }

    pub(crate) fn dht(&self) -> Option<DhtHandle> {
        self.dht
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn tracker(&self) -> Arc<TrackerClient> {
        Arc::clone(&self.tracker)
    }

    /// Takes one connection slot (a dial, an inbound handshake or a
    /// connection) for `ip`, or `None` past [`limits::PEERS_TOTAL`] in total
    /// or [`PEERS_PER_IP`] for one address (loopback is exempt, for tests).
    pub(crate) fn try_slot(self: &Arc<Self>, ip: IpAddr) -> Option<PeerSlot> {
        let mut per_ip = self.per_ip.lock().unwrap_or_else(PoisonError::into_inner);
        let n = per_ip.get(&ip).copied().unwrap_or(0);
        if n >= PEERS_PER_IP && !ip.is_loopback() {
            return None;
        }
        // Every increment happens under the per IP lock, so check then add is exact.
        if self.peers_total.load(Ordering::Relaxed) >= limits::PEERS_TOTAL {
            return None;
        }
        self.peers_total.fetch_add(1, Ordering::Relaxed);
        per_ip.insert(ip, n + 1);
        Some(PeerSlot {
            shared: Arc::clone(self),
            ip,
        })
    }

    /// Claims the absolute paths of a torrent's files. Fails, naming the
    /// other torrent, when one of them already belongs to another torrent in
    /// this session (two torrents must never write the same file).
    pub(crate) fn claim_paths(&self, ih: InfoHash, paths: &[PathBuf]) -> Result<(), InfoHash> {
        let mut claims = self.claims.lock().unwrap_or_else(PoisonError::into_inner);
        let keys: Vec<String> = paths.iter().map(|p| path_key(p)).collect();
        for k in &keys {
            if let Some(other) = claims.get(k).filter(|o| **o != ih) {
                return Err(*other);
            }
        }
        for k in keys {
            claims.insert(k, ih);
        }
        Ok(())
    }

    /// Gives back every path claimed by `ih`.
    pub(crate) fn release_paths(&self, ih: &InfoHash) {
        self.claims
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, o| o != ih);
    }

    pub(crate) fn record_failure(&self, cause: &'static str) {
        *self
            .failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(cause)
            .or_insert(0) += 1;
    }

    pub(crate) fn known_hashes(&self) -> Vec<InfoHash> {
        self.registry
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .copied()
            .collect()
    }

    pub(crate) fn torrent_sender(&self, ih: &InfoHash) -> Option<mpsc::Sender<TorrentCmd>> {
        self.registry
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(ih)
            .cloned()
    }

    fn register(&self, ih: InfoHash, tx: mpsc::Sender<TorrentCmd>) {
        self.registry
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(ih, tx);
    }

    fn unregister(&self, ih: &InfoHash) {
        self.registry
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(ih);
    }

    /// DHT may run: on in settings, not strict, no proxy.
    fn dht_allowed(&self) -> bool {
        let s = self.settings();
        s.dht && s.privacy != Privacy::Strict && self.net.proxy.is_none()
    }

    async fn start_dht(&self) {
        if !self.dht_allowed() || self.dht().is_some() {
            return;
        }
        let s = self.settings();
        let cfg = DhtConfig {
            port: 0,
            // The address everything else was bound with at start, not a
            // later setting: one interface for every socket until restart.
            bind: self.net.bind_address,
            bootstrap: s.dht_bootstrap.clone(),
            state: resume::load_dht(&self.data_dir).await,
            ipv6: true,
            bind_device: self.net.bind_device.clone(),
            ..DhtConfig::default()
        };
        match DhtHandle::start(cfg).await {
            Ok(h) => *self.dht.write().unwrap_or_else(PoisonError::into_inner) = Some(h),
            Err(e) => eprintln!("waypoint: DHT did not start: {e}"),
        }
    }

    async fn stop_dht(&self) {
        let h = self
            .dht
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(h) = h {
            let _ = resume::save_dht(&self.data_dir, h.save_state().await).await;
            h.shutdown().await;
        }
    }
}

/// A path rebuilt from its components, so it uses this OS's separator
/// throughout (a root typed as `C:/x` joined with a subdirectory would
/// otherwise show as `C:/x\sub`) and has no `.` components.
fn clean_path(p: &Path) -> PathBuf {
    p.components()
        .filter(|c| !matches!(c, std::path::Component::CurDir))
        .collect()
}

/// A path as compared for claims: case folded where the file system usually
/// ignores case (Windows, macOS).
fn path_key(p: &Path) -> String {
    let s = p.to_string_lossy();
    if cfg!(any(windows, target_os = "macos")) {
        s.to_lowercase()
    } else {
        s.into_owned()
    }
}

/// Connections (dials, inbound handshakes, peers) to or from one IP address.
pub(crate) const PEERS_PER_IP: usize = 3;

/// One counted connection slot. Given back when dropped, so a slot can never
/// leak: not on a failed dial, a closed peer, a removed torrent or shutdown.
pub(crate) struct PeerSlot {
    shared: Arc<Shared>,
    ip: IpAddr,
}

impl Drop for PeerSlot {
    fn drop(&mut self) {
        self.shared.peers_total.fetch_sub(1, Ordering::Relaxed);
        let mut per_ip = self
            .shared
            .per_ip
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = per_ip.get_mut(&self.ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                per_ip.remove(&self.ip);
            }
        }
    }
}

fn kib(n: u32) -> u64 {
    u64::from(n) * 1024
}

// The session

struct Entry {
    ih: InfoHash,
    tx: mpsc::Sender<TorrentCmd>,
    status: watch::Receiver<Arc<TorrentStatus>>,
    join: JoinHandle<()>,
}

struct Session {
    shared: Arc<Shared>,
    config_file: Option<PathBuf>,
    torrents: Vec<Entry>,
    generation: u64,
    stop_listener: watch::Sender<bool>,
}

impl Session {
    async fn new(cfg: EngineConfig, opts: EngineOptions) -> io::Result<Self> {
        let s = cfg.settings.clone();
        let proxy = match s.proxy.as_deref() {
            Some(url) => Some(ProxyConfig::parse(url).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("proxy setting: {e}"))
            })?),
            None => None,
        };
        let net = NetConfig {
            bind_address: s.bind_address,
            bind_device: s.bind_device.clone(),
            proxy,
            ..NetConfig::default()
        };
        let transport = opts.transport.unwrap_or(match s.transport {
            Transport::Both => OutTransport::Both,
            Transport::Tcp => OutTransport::Tcp,
        });
        let clock = Clock::new();
        let (stop_tx, stop_rx) = watch::channel(false);
        let mut listener = None;
        let mut utp = None;
        let mut listen_port = 0;
        let mut net_error = None;
        if net.proxy.is_none() {
            match listener::bind(&net, s.listen_port, true).await {
                Ok((tcp, u)) => {
                    listen_port = tcp.local_addr()?.port();
                    utp = u;
                    listener = Some(tcp);
                }
                // A bind address or device that cannot be used: start anyway,
                // so the user can fix the setting, but nothing connects and
                // every torrent says why.
                Err(e) if net.bind_address.is_some() || net.bind_device.is_some() => {
                    eprintln!("waypoint: error: not listening: {e}");
                    net_error = Some(format!("network unusable: {e}"));
                }
                Err(e) => return Err(e),
            }
        }
        let mut rand = [0u8; 16];
        getrandom::fill(&mut rand).map_err(|e| io::Error::other(e.to_string()))?;
        let mut id12 = [0u8; 12];
        id12.copy_from_slice(rand.get(..12).unwrap_or(&[0; 12]));
        let mut key = [0u8; 4];
        key.copy_from_slice(rand.get(12..16).unwrap_or(&[0; 4]));
        let shared = Arc::new(Shared {
            clock,
            peer_id: PeerId::ours(id12),
            data_dir: cfg.data_dir.clone(),
            listen_port,
            limits: Arc::new(RateLimits::new(
                clock,
                kib(s.down_limit_kib),
                kib(s.up_limit_kib),
            )),
            peers_total: AtomicUsize::new(0),
            per_ip: Mutex::new(HashMap::new()),
            claims: Mutex::new(HashMap::new()),
            piece_mem: AtomicUsize::new(0),
            utp: utp.clone(),
            tracker_key: u32::from_le_bytes(key),
            tracker: Arc::new(TrackerClient::new(net.clone()).await?),
            net,
            transport,
            plaintext: opts.plaintext,
            settings: RwLock::new(s),
            dht: RwLock::new(None),
            registry: RwLock::new(HashMap::new()),
            failures: Mutex::new(BTreeMap::new()),
            net_error,
            incoming_seen: std::sync::atomic::AtomicBool::new(false),
        });
        if let Some(tcp) = listener {
            // A uTP only engine takes no TCP at all, in either direction. The
            // listener was still bound so TCP and uTP share the port number.
            let tcp = (transport != OutTransport::Utp).then_some(tcp);
            listener::spawn(Arc::clone(&shared), tcp, utp, stop_rx);
        }
        shared.start_dht().await;
        Ok(Self {
            shared,
            config_file: cfg.config_file,
            torrents: Vec::new(),
            generation: 0,
            stop_listener: stop_tx,
        })
    }

    /// Starts every torrent saved in the data directory.
    async fn load_saved(&mut self) {
        let root = self.shared.settings().download_root;
        for stored in resume::load_all(&self.shared.data_dir).await {
            let resume = stored.resume;
            let subdir = resume.as_ref().and_then(|r| r.subdir.clone());
            // The saved absolute path wins, so a changed download root does
            // not move torrents that already have data.
            let save_path = match (
                resume.as_ref().and_then(|r| r.save_path.as_deref()),
                &subdir,
            ) {
                (Some(p), _) => clean_path(Path::new(p)),
                (None, Some(s)) => clean_path(&root.join(s)),
                (None, None) => clean_path(&root),
            };
            let paused = resume.as_ref().is_some_and(|r| r.paused);
            let (meta, magnet) = match stored.source {
                resume::StoredSource::Torrent(bytes) => match metainfo::parse(&bytes) {
                    Ok(m) => (Some(m), None),
                    Err(e) => {
                        eprintln!("waypoint: skipping a saved torrent: {e}");
                        continue;
                    }
                },
                resume::StoredSource::Magnet(uri) => match magnet::parse(uri.trim()) {
                    Ok(m) => (None, Some(m)),
                    Err(e) => {
                        eprintln!("waypoint: skipping a saved magnet: {e}");
                        continue;
                    }
                },
            };
            let ih = meta
                .as_ref()
                .map(|m| m.info_hash)
                .or(magnet.as_ref().map(|m| m.info_hash));
            if ih.is_some_and(|ih| self.find(TorrentId::from(ih)).is_some()) {
                continue;
            }
            self.spawn_torrent(Setup {
                meta,
                magnet,
                subdir,
                save_path,
                paused,
                resume,
            })
            .await;
        }
    }

    async fn spawn_torrent(&mut self, setup: Setup) {
        let (t, status, events, internal) = Torrent::new(Arc::clone(&self.shared), setup).await;
        let ih = status.borrow().info_hash;
        let (tx, rx) = mpsc::channel(TORRENT_QUEUE);
        self.shared.register(ih, tx.clone());
        let join = tokio::spawn(t.run(rx, events, internal));
        self.torrents.push(Entry {
            ih,
            tx,
            status,
            join,
        });
    }

    async fn run(
        &mut self,
        mut rx: mpsc::Receiver<Envelope>,
        snap_tx: watch::Sender<Arc<Snapshot>>,
    ) {
        let mut tick = tokio::time::interval(SNAPSHOT_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut dht_save = tokio::time::interval(DHT_SAVE_INTERVAL);
        dht_save.tick().await;
        loop {
            tokio::select! {
                msg = rx.recv() => {
                    let Some((cmd, reply)) = msg else { break };
                    let shutdown = matches!(cmd, EngineCommand::Shutdown);
                    let result = self.apply(cmd).await;
                    self.publish(&snap_tx);
                    let _ = reply.send(result);
                    if shutdown {
                        return;
                    }
                }
                _ = tick.tick() => {
                    if self.changed() {
                        self.publish(&snap_tx);
                    }
                }
                _ = dht_save.tick() => {
                    if let Some(d) = self.shared.dht() {
                        let _ = resume::save_dht(&self.shared.data_dir, d.save_state().await).await;
                    }
                }
            }
        }
        // Every handle was dropped: stop cleanly anyway.
        self.shutdown().await;
    }

    fn changed(&mut self) -> bool {
        let mut any = false;
        for t in &mut self.torrents {
            if t.status.has_changed().unwrap_or(false) {
                t.status.mark_unchanged();
                any = true;
            }
        }
        any
    }

    fn publish(&mut self, snap_tx: &watch::Sender<Arc<Snapshot>>) {
        self.generation += 1;
        snap_tx.send_replace(Arc::new(self.build()));
    }

    fn find(&self, id: TorrentId) -> Option<usize> {
        self.torrents.iter().position(|t| t.ih == id.info_hash())
    }

    fn selected(&self, sel: Selection) -> Result<Vec<usize>, EngineError> {
        match sel {
            Selection::All => Ok((0..self.torrents.len()).collect()),
            Selection::One(id) => self
                .find(id)
                .map(|i| vec![i])
                .ok_or(EngineError::NotFound(id)),
        }
    }

    async fn ask<T>(
        &self,
        i: usize,
        make: impl FnOnce(oneshot::Sender<T>) -> TorrentCmd,
    ) -> Result<T, EngineError> {
        let t = self
            .torrents
            .get(i)
            .ok_or_else(|| EngineError::Failed("torrent gone".into()))?;
        let (tx, rx) = oneshot::channel();
        t.tx.send(make(tx))
            .await
            .map_err(|_| EngineError::Failed("the torrent task has stopped".into()))?;
        rx.await
            .map_err(|_| EngineError::Failed("the torrent task has stopped".into()))
    }

    async fn apply(&mut self, cmd: EngineCommand) -> Result<(), EngineError> {
        match cmd {
            EngineCommand::Add {
                source,
                subdir,
                paused,
            } => self.add(source, subdir, paused).await?,
            EngineCommand::Pause(sel) => {
                for i in self.selected(sel)? {
                    self.ask(i, TorrentCmd::Pause).await?;
                }
            }
            EngineCommand::Resume(sel) => {
                for i in self.selected(sel)? {
                    self.ask(i, TorrentCmd::Resume).await?;
                }
            }
            EngineCommand::Remove { id, delete_data } => {
                let i = self.find(id).ok_or(EngineError::NotFound(id))?;
                let deleted = self
                    .ask(i, |reply| TorrentCmd::Remove { delete_data, reply })
                    .await?;
                // The torrent is gone either way; a failed delete is still reported.
                let t = self.torrents.remove(i);
                self.shared.unregister(&t.ih);
                let _ = t.join.await;
                deleted.map_err(EngineError::Failed)?;
            }
            EngineCommand::Recheck(id) => {
                let i = self.find(id).ok_or(EngineError::NotFound(id))?;
                self.ask(i, TorrentCmd::Recheck).await?;
            }
            EngineCommand::SetFilePriorities { id, files } => {
                let i = self.find(id).ok_or(EngineError::NotFound(id))?;
                self.ask(i, |r| TorrentCmd::SetPriorities(files, r))
                    .await?
                    .map_err(EngineError::Failed)?;
            }
            EngineCommand::AddPeers { id, peers } => {
                let i = self.find(id).ok_or(EngineError::NotFound(id))?;
                self.ask(i, |r| TorrentCmd::AddPeers(peers, r)).await?;
            }
            EngineCommand::ChangeSettings(changes) => self.change_settings(changes).await?,
            EngineCommand::Shutdown => self.shutdown().await,
        }
        Ok(())
    }

    async fn add(
        &mut self,
        source: LoadedSource,
        subdir: Option<PathBuf>,
        paused: bool,
    ) -> Result<(), EngineError> {
        let id = source.id();
        if self.find(id).is_some() {
            return Err(EngineError::AlreadyExists(id));
        }
        let mut save_path = self.shared.settings().download_root;
        if let Some(sub) = &subdir {
            save_path.push(sub);
        }
        let save_path = clean_path(&save_path);
        let data_dir = self.shared.data_dir.clone();
        let ih = id.info_hash();
        let fail = |e: io::Error| EngineError::Failed(format!("saving the torrent: {e}"));
        let (meta, magnet) = match source {
            LoadedSource::Torrent { meta, bytes } => {
                resume::save_torrent(&data_dir, &ih, bytes)
                    .await
                    .map_err(fail)?;
                (Some(*meta), None)
            }
            LoadedSource::Magnet(m) => {
                resume::save_magnet(&data_dir, &ih, &m.to_uri())
                    .await
                    .map_err(fail)?;
                (None, Some(m))
            }
        };
        self.spawn_torrent(Setup {
            meta,
            magnet,
            subdir: subdir.map(|s| s.to_string_lossy().into_owned()),
            save_path,
            paused,
            resume: None,
        })
        .await;
        Ok(())
    }

    async fn change_settings(&mut self, changes: Vec<SettingChange>) -> Result<(), EngineError> {
        let before = self.shared.settings();
        {
            let mut s = self
                .shared
                .settings
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            for c in &changes {
                s.apply(c);
            }
        }
        let after = self.shared.settings();
        self.shared
            .limits
            .set(kib(after.down_limit_kib), kib(after.up_limit_kib));
        if self.shared.dht_allowed() {
            self.shared.start_dht().await;
        } else if before.dht || before.privacy != after.privacy {
            self.shared.stop_dht().await;
        }
        for i in 0..self.torrents.len() {
            let _ = self.ask(i, TorrentCmd::Settings).await;
        }
        self.save_settings(&after).await
    }

    async fn save_settings(&self, s: &Settings) -> Result<(), EngineError> {
        let Some(path) = &self.config_file else {
            return Ok(());
        };
        let json = serde_json::to_vec_pretty(s)
            .map_err(|e| EngineError::Failed(format!("encoding settings: {e}")))?;
        write_atomic(path, &json)
            .await
            .map_err(|e| EngineError::Failed(format!("saving {}: {e}", path.display())))
    }

    async fn shutdown(&mut self) {
        let _ = self.stop_listener.send(true);
        let mut waits = Vec::new();
        for t in &self.torrents {
            let (tx, rx) = oneshot::channel();
            if t.tx.send(TorrentCmd::Shutdown(tx)).await.is_ok() {
                waits.push(rx);
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(20), async {
            for w in waits {
                let _ = w.await;
            }
        })
        .await;
        for t in self.torrents.drain(..) {
            self.shared.unregister(&t.ih);
            t.join.abort();
        }
        self.shared.stop_dht().await;
    }

    fn build(&self) -> Snapshot {
        let statuses: Vec<Arc<TorrentStatus>> = self
            .torrents
            .iter()
            .map(|t| t.status.borrow().clone())
            .collect();
        build_snapshot(self.generation, &self.shared, &statuses)
    }
}

/// The one function that turns torrent statuses into a [`Snapshot`].
fn build_snapshot(generation: u64, shared: &Shared, statuses: &[Arc<TorrentStatus>]) -> Snapshot {
    let settings = shared.settings();
    let mut stats = SessionStats {
        torrents: u32::try_from(statuses.len()).unwrap_or(u32::MAX),
        dht_nodes: shared
            .dht()
            .map(|d| u32::try_from(d.node_count()).unwrap_or(u32::MAX)),
        listen_port: shared.listen_port,
        handshake_failures: shared
            .failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect(),
        ..SessionStats::default()
    };
    let torrents = statuses
        .iter()
        .map(|t| {
            if matches!(
                t.state,
                TorrentState::Downloading
                    | TorrentState::Seeding
                    | TorrentState::FetchingMetadata
                    | TorrentState::Checking
            ) {
                stats.active += 1;
            }
            stats.down_rate += t.down_rate;
            stats.up_rate += t.up_rate;
            stats.downloaded += t.session_down;
            stats.uploaded += t.session_up;
            stats.peers += u32::try_from(t.peers.len()).unwrap_or(u32::MAX);
            torrent_view(t)
        })
        .collect();
    Snapshot {
        generation,
        settings: settings.redacted(),
        torrents,
        stats,
    }
}

fn ratio(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        0.0
    } else {
        (part as f64 / whole as f64).clamp(0.0, 1.0)
    }
}

fn torrent_view(t: &TorrentStatus) -> TorrentView {
    let progress = if t.piece_count == 0 {
        0.0
    } else if t.wanted_pieces == 0 {
        1.0
    } else {
        ratio(u64::from(t.wanted_have), u64::from(t.wanted_pieces))
    };
    let eta_secs = (t.down_rate > 0 && t.wanted_left > 0).then(|| t.wanted_left / t.down_rate);
    TorrentView {
        detail: TorrentDetail {
            summary: TorrentSummary {
                id: TorrentId::from(t.info_hash),
                name_from_torrent: SwarmText::new(&t.name),
                state: t.state,
                progress,
                size: t.size,
                have: t.have_bytes,
                downloaded: t.downloaded,
                uploaded: t.uploaded,
                down_rate: t.down_rate,
                up_rate: t.up_rate,
                peers: u32::try_from(t.peers.len()).unwrap_or(u32::MAX),
                eta_secs,
            },
            save_path: t.save_path.clone(),
            piece_length: t.piece_length,
            piece_count: t.piece_count,
            pieces_have: t.pieces_have,
            private: t.private,
            comment_from_torrent: t.comment.as_deref().map(SwarmText::new),
            error: t.error.as_deref().map(SwarmText::new),
            no_peers_reason: t.no_peers_reason.clone(),
        },
        peers: t
            .peers
            .iter()
            .map(|p| PeerInfo {
                addr: p.addr,
                client_from_peer: p.client.as_deref().map(SwarmText::new),
                encrypted: p.encrypted,
                progress: ratio(u64::from(p.have), u64::from(t.piece_count)),
                down_rate: p.down_rate,
                up_rate: p.up_rate,
                flags: PeerFlags {
                    am_choking: p.am_choking,
                    am_interested: p.am_interested,
                    peer_choking: p.peer_choking,
                    peer_interested: p.peer_interested,
                    incoming: p.incoming,
                },
                transport: if p.utp {
                    PeerTransport::Utp
                } else {
                    PeerTransport::Tcp
                },
            })
            .collect(),
        files: t
            .files
            .iter()
            .zip(0u32..)
            .map(|(f, index)| FileInfo {
                index,
                path_from_torrent: join_path(&f.path),
                size: f.size,
                have: f.have,
                progress: if f.size == 0 {
                    1.0
                } else {
                    ratio(f.have, f.size)
                },
                priority: f.priority,
            })
            .collect(),
        trackers: t
            .trackers
            .iter()
            .map(|tr| TrackerInfo {
                url: SwarmText::new(&tr.url),
                tier: tr.tier,
                status: tr.status.clone(),
                message_from_tracker: tr.message.as_deref().map(SwarmText::new),
                seeders: tr.seeders,
                leechers: tr.leechers,
                peers: tr.peers,
                next_announce_secs: tr.next_announce_ms.map(|ms| ms / 1000),
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_settings(dir: &Path) -> Settings {
        Settings {
            download_root: dir.join("root"),
            listen_port: 0,
            dht: false,
            bind_address: Some("127.0.0.1".parse().unwrap()),
            ..Settings::default()
        }
    }

    #[test]
    fn clean_path_uses_one_separator() {
        let p = clean_path(Path::new("a/./b"));
        assert_eq!(p, Path::new("a").join("b"));
        if cfg!(windows) {
            let mixed = Path::new("C:/dl").join("movies");
            assert_eq!(clean_path(&mixed).to_string_lossy(), r"C:\dl\movies");
        }
    }

    #[tokio::test]
    async fn peer_slots_are_capped_and_given_back() {
        let dir = std::env::temp_dir().join(format!("wp-engine-slots-{}", std::process::id()));
        let session = Session::new(
            EngineConfig {
                settings: test_settings(&dir),
                data_dir: dir.clone(),
                config_file: None,
            },
            EngineOptions::default(),
        )
        .await
        .unwrap();
        let shared = Arc::clone(&session.shared);
        let ip: IpAddr = "192.0.2.7".parse().unwrap();
        let held: Vec<PeerSlot> = (0..PEERS_PER_IP)
            .map(|_| shared.try_slot(ip).unwrap())
            .collect();
        assert!(shared.try_slot(ip).is_none(), "per IP cap");
        drop(held);
        assert_eq!(shared.peers_total.load(Ordering::Relaxed), 0);
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let many: Vec<PeerSlot> = (0..limits::PEERS_TOTAL)
            .map(|_| shared.try_slot(lo).unwrap())
            .collect();
        assert!(shared.try_slot(lo).is_none(), "session cap");
        drop(many);
        assert_eq!(shared.peers_total.load(Ordering::Relaxed), 0);
        assert!(shared.per_ip.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn token_is_64_hex_and_random() {
        let a = new_ipc_token().unwrap();
        let b = new_ipc_token().unwrap();
        assert_eq!(a.len(), 64);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[tokio::test]
    async fn read_torrent_file_caps_size() {
        let dir = std::env::temp_dir();
        let small = dir.join(format!("wp-engine-small-{}", std::process::id()));
        std::fs::write(&small, b"d1:ai1ee").unwrap();
        assert_eq!(read_torrent_file(&small).await.unwrap(), b"d1:ai1ee");
        let big = dir.join(format!("wp-engine-big-{}", std::process::id()));
        let f = std::fs::File::create(&big).unwrap();
        f.set_len(TORRENT_FILE_MAX as u64 + 1).unwrap();
        drop(f);
        assert!(read_torrent_file(&big).await.is_err());
        assert!(read_torrent_file(&dir).await.is_err());
        let _ = std::fs::remove_file(big);
    }

    #[tokio::test]
    async fn settings_are_saved_and_snapshot_follows() {
        let dir = std::env::temp_dir().join(format!("wp-engine-cfg-{}", std::process::id()));
        let file = dir.join("config.json");
        let e = Engine::start(EngineConfig {
            settings: test_settings(&dir),
            data_dir: dir.clone(),
            config_file: Some(file.clone()),
        })
        .await
        .unwrap();
        let g0 = e.snapshot().generation;
        e.send(EngineCommand::ChangeSettings(vec![
            SettingChange::UpLimitKib(7),
        ]))
        .await
        .unwrap();
        assert_eq!(e.snapshot().settings.up_limit_kib, 7);
        assert!(e.snapshot().generation > g0);
        let saved: Settings = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        assert_eq!(saved.up_limit_kib, 7);
        let missing = TorrentId::from(crate::id::InfoHash([9; 20]));
        assert_eq!(
            e.send(EngineCommand::Recheck(missing)).await,
            Err(EngineError::NotFound(missing))
        );
        e.send(EngineCommand::Shutdown).await.unwrap();
        e.stopped().await;
        assert_eq!(
            e.send(EngineCommand::Pause(Selection::All)).await,
            Err(EngineError::Stopped)
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
