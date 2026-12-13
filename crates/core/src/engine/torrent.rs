//! Edge: one task per torrent.
//!
//! Orchestration only: the decisions are made by the pure modules (the
//! picker in `pieces`, the choker in `peer::choke`, tracker tier order in
//! `tracker`, file to piece priorities in `storage`, extension messages in
//! `peer::ext`). This task owns the torrent's state, its peer connections,
//! the piece buffers, the address book and the tracker and DHT schedules, and
//! publishes a [`TorrentStatus`] after every change.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use sha1::{Digest, Sha1};
use tokio::sync::{mpsc, oneshot, watch};

use super::{PeerSlot, Shared, resume};
use crate::app::model::TorrentState;
use crate::id::{InfoHash, PeerId};
use crate::limits::{self, BLOCK_SIZE};
use crate::magnet::Magnet;
use crate::metainfo::{self, Metainfo};
use crate::peer::choke::{ChokePeer, Choker, REGULAR_SLOTS};
use crate::peer::conn::{
    self, CloseReason, ConnCtx, ConnStats, Established, Ours, PeerCmd, PeerEvent, ServeState,
    Transport,
};
use crate::peer::ext::{
    self, ExtHandshake, MetadataAssembler, MetadataMsg, PEX_FLAG_ENCRYPTION, PEX_FLAG_SEED,
    PEX_FLAG_UTP, Pex, UT_METADATA, UT_PEX,
};
use crate::peer::{BlockRef, Message, max_message_len};
use crate::pieces::{Bitfield, PeerKey, Picker, PiecePriority};
use crate::storage::disk::{Storage, StorageParams, verify_all};
use crate::storage::{self, FilePriority, Layout, ResumeData};
use crate::tracker::{self, AnnounceRequest, AnnounceResponse, Event, TrackerKind};

/// How often the torrent runs its timers.
const TICK: Duration = Duration::from_millis(250);
/// Events from peers queued before connections wait.
const EVENT_QUEUE: usize = 1024;
/// Commands queued to one peer before it counts as stuck and is dropped.
const PEER_QUEUE: usize = 1024;
/// Outbound connection attempts in flight per torrent.
const HALF_OPEN_MAX: usize = 16;
/// Addresses remembered per torrent.
const BOOK_MAX: usize = 2000;
/// Deepest request pipeline per peer.
const PIPELINE_MAX: usize = 512;
/// ut_pex messages are sent at most this often per peer.
const PEX_INTERVAL_MS: u64 = 60_000;
/// Received ut_pex messages closer together than this are ignored (a little
/// slack under the minute BEP 11 asks for).
const PEX_RECV_MIN_MS: u64 = 50_000;
/// Addresses taken from one tracker response or one DHT lookup.
const PEERS_PER_SOURCE: usize = 200;
/// Announce interval bounds.
const ANNOUNCE_MIN_MS: u64 = 60_000;
const ANNOUNCE_MAX_MS: u64 = 3_600_000;
/// Retry after a round where no tracker answered.
const ANNOUNCE_RETRY_MS: u64 = 120_000;
/// Time allowed for `stopped` announces.
const STOPPED_TIMEOUT: Duration = Duration::from_secs(3);
/// DHT lookup interval.
const DHT_INTERVAL_MS: u64 = 15 * 60_000;
/// A peer that unchoked us and sent nothing for this long is snubbed.
const SNUB_MS: u64 = 60_000;
/// A ut_metadata request not answered in this time is asked elsewhere.
const METADATA_TIMEOUT_MS: u64 = 20_000;
/// A peer that rejected or ignored a metadata request is asked again after this.
const METADATA_RETRY_MS: u64 = 30_000;
/// A metadata request unanswered this long may be sent to a second peer too.
const METADATA_DUP_MS: u64 = 5_000;
/// Metadata pieces kept from failed rounds.
const META_SUSPECTS_MAX: usize = 4096;
/// Numwant in announces.
const NUMWANT: u32 = 50;
/// Haves remembered for a peer before metadata arrives.
const EARLY_HAVES_MAX: usize = 100_000;

/// Plain status of one torrent, turned into the snapshot by the session.
#[derive(Debug, Clone)]
pub(crate) struct TorrentStatus {
    pub info_hash: InfoHash,
    pub name: String,
    pub state: TorrentState,
    pub size: u64,
    pub have_bytes: u64,
    pub wanted_pieces: u32,
    pub wanted_have: u32,
    pub wanted_left: u64,
    pub downloaded: u64,
    pub uploaded: u64,
    pub session_down: u64,
    pub session_up: u64,
    pub down_rate: u64,
    pub up_rate: u64,
    pub save_path: PathBuf,
    pub piece_length: u32,
    pub piece_count: u32,
    pub pieces_have: u32,
    pub private: bool,
    pub comment: Option<String>,
    pub error: Option<String>,
    pub no_peers_reason: Option<String>,
    pub peers: Vec<PeerStatus>,
    pub files: Vec<FileStatus>,
    pub trackers: Vec<TrackerStatus>,
}

/// One peer in a [`TorrentStatus`].
#[derive(Debug, Clone)]
pub(crate) struct PeerStatus {
    pub addr: SocketAddr,
    pub client: Option<String>,
    pub encrypted: bool,
    pub utp: bool,
    pub have: u32,
    pub down_rate: u64,
    pub up_rate: u64,
    pub am_choking: bool,
    pub am_interested: bool,
    pub peer_choking: bool,
    pub peer_interested: bool,
    pub incoming: bool,
}

/// One file in a [`TorrentStatus`].
#[derive(Debug, Clone)]
pub(crate) struct FileStatus {
    pub path: Vec<String>,
    pub size: u64,
    pub have: u64,
    pub priority: FilePriority,
}

/// One tracker in a [`TorrentStatus`].
#[derive(Debug, Clone)]
pub(crate) struct TrackerStatus {
    pub url: String,
    pub tier: u32,
    pub status: String,
    pub message: Option<String>,
    pub seeders: Option<u32>,
    pub leechers: Option<u32>,
    pub peers: u32,
    pub next_announce_ms: Option<u64>,
}

/// A command from the session (or the listener, for inbound peers).
pub(crate) enum TorrentCmd {
    Pause(oneshot::Sender<()>),
    Resume(oneshot::Sender<()>),
    Recheck(oneshot::Sender<()>),
    SetPriorities(
        Vec<(usize, FilePriority)>,
        oneshot::Sender<Result<(), String>>,
    ),
    AddPeers(Vec<SocketAddr>, oneshot::Sender<()>),
    Settings(oneshot::Sender<()>),
    Inbound(Box<Established>, PeerSlot),
    Remove {
        delete_data: bool,
        /// `Err` names the files that could not be deleted.
        reply: oneshot::Sender<Result<(), String>>,
    },
    Shutdown(oneshot::Sender<()>),
}

/// What the session knows when it adds or loads a torrent.
pub(crate) struct Setup {
    pub meta: Option<Metainfo>,
    pub magnet: Option<Magnet>,
    pub subdir: Option<String>,
    pub save_path: PathBuf,
    pub paused: bool,
    pub resume: Option<ResumeData>,
}

pub(crate) enum Internal {
    Checked(io::Result<Bitfield>),
    Hashed {
        index: u32,
        ok: bool,
        write: io::Result<()>,
        data: Vec<u8>,
    },
    Dialed {
        addr: SocketAddr,
        result: Result<Box<Established>, &'static str>,
        slot: PeerSlot,
    },
    Tracker {
        round: u64,
        url: String,
        result: Result<AnnounceResponse, String>,
    },
    AnnounceDone {
        round: u64,
        event: Event,
    },
    DhtPeers(Vec<SocketAddr>),
    DhtDone,
}

struct PeerConn {
    /// Counted in the session totals until this connection is dropped.
    _slot: PeerSlot,
    addr: SocketAddr,
    /// Where others can connect to this peer, for PEX.
    listen_addr: Option<SocketAddr>,
    tx: mpsc::Sender<PeerCmd>,
    stats: Arc<ConnStats>,
    incoming: bool,
    transport: Transport,
    encrypted: bool,
    peer_id: PeerId,
    client: Option<String>,
    bitfield: Option<Bitfield>,
    early_bitfield: Option<Vec<u8>>,
    early_haves: Vec<u32>,
    am_choking: bool,
    am_interested: bool,
    peer_choking: bool,
    peer_interested: bool,
    inflight: usize,
    last_block_ms: u64,
    unchoked_us_ms: u64,
    ext: Option<ExtHandshake>,
    pex_sent: HashSet<SocketAddr>,
    pex_last_ms: Option<u64>,
    /// When we last took a ut_pex message from this peer.
    pex_recv_ms: Option<u64>,
    meta_request: Option<(u32, u64)>,
    /// No metadata request to this peer before this time (after a reject or
    /// a timeout).
    meta_retry_ms: u64,
}

#[derive(Default)]
struct BookEntry {
    failures: u32,
    next_try_ms: u64,
    connected: bool,
    connecting: bool,
    /// Known to have every piece (PEX flag or a bitfield seen before): not
    /// worth a connection while we seed too.
    seed: bool,
    /// When it was learned, for eviction.
    added_ms: u64,
}

struct TrackerState {
    url: String,
    tier: u32,
    status: String,
    message: Option<String>,
    seeders: Option<u32>,
    leechers: Option<u32>,
    peers: u32,
}

/// Who sent one metadata piece, and the SHA-1 of what they sent.
#[derive(Debug, Clone, Copy)]
struct MetaPiece {
    ip: IpAddr,
    hash: [u8; 20],
}

/// A piece being assembled in memory, reserved in full when it is opened.
struct PieceBuf {
    data: Vec<u8>,
    /// Last time a block for it arrived (or it was opened), in ms.
    touched_ms: u64,
}

struct Ready {
    meta: Arc<Metainfo>,
    storage: Arc<Storage>,
    picker: Picker,
    priorities: Vec<FilePriority>,
    file_have: Vec<u64>,
    wanted_bytes: u64,
}

/// One torrent's task state.
pub(crate) struct Torrent {
    shared: Arc<Shared>,
    ih: InfoHash,
    name: String,
    subdir: Option<String>,
    save_path: PathBuf,
    tiers: Vec<Vec<String>>,
    magnet: Option<Magnet>,
    private: bool,
    comment: Option<String>,
    paused: bool,
    stopped_by_ratio: bool,
    checking: bool,
    error: Option<String>,
    ready: Option<Ready>,
    /// Metadata of a torrent added paused, whose files are not created until
    /// it starts (so a file skipped meanwhile never appears), with its priorities.
    deferred: Option<(Metainfo, Vec<FilePriority>)>,
    /// Metadata whose storage failed to open: retried by Resume or Recheck.
    failed_meta: Option<Arc<Metainfo>>,
    /// The running full or partial hash check, aborted by Pause and Remove.
    check_task: Option<tokio::task::JoinHandle<()>>,
    /// A check stopped by Pause, run again on Resume (`None` inside: every piece).
    check_again: Option<Option<Bitfield>>,
    /// The running DHT lookup, aborted by Pause and Remove.
    dht_task: Option<tokio::task::JoinHandle<()>>,
    serve: Arc<ServeState>,
    resume: Option<ResumeData>,
    buffers: HashMap<u32, PieceBuf>,
    hashing: HashSet<u32>,
    contributors: HashMap<u32, BTreeMap<u32, (PeerKey, IpAddr)>>,
    suspects: HashMap<u32, Vec<(u32, IpAddr, [u8; 20])>>,
    strikes: HashMap<IpAddr, u32>,
    banned: HashSet<IpAddr>,
    pending_haves: Vec<u32>,
    peers: HashMap<PeerKey, PeerConn>,
    next_key: PeerKey,
    book: HashMap<SocketAddr, BookEntry>,
    connecting: usize,
    events_tx: mpsc::Sender<(PeerKey, PeerEvent)>,
    internal_tx: mpsc::UnboundedSender<Internal>,
    choker: Choker,
    last_choke_ms: u64,
    rechoke: bool,
    meta_asm: Option<MetadataAssembler>,
    /// This round: metadata piece to who sent it and the SHA-1 of what they sent.
    meta_from: HashMap<u32, MetaPiece>,
    /// Pieces from rounds whose result failed the info hash, judged against
    /// the copy that passes.
    meta_suspects: Vec<(u32, MetaPiece)>,
    /// After a failed round with several senders: fetch the whole metadata
    /// from one peer at a time, so a failure names the liar.
    meta_solo_mode: bool,
    meta_solo: Option<PeerKey>,
    trackers: Vec<TrackerState>,
    /// Trackers of the torrent that are not used: URL, tier, why.
    skipped_trackers: Vec<(String, u32, &'static str)>,
    announcing: bool,
    /// Counts announce rounds; results of an older round (from before a
    /// pause or resume) are ignored.
    announce_round: u64,
    next_announce_ms: u64,
    started_sent: bool,
    completed_pending: bool,
    announce_ok: bool,
    min_interval_ms: u64,
    dht_running: bool,
    next_dht_ms: u64,
    downloaded_base: u64,
    uploaded_base: u64,
    downloaded: u64,
    uploaded_closed: u64,
    resume_dirty: bool,
    last_resume_ms: u64,
    status_tx: watch::Sender<Arc<TorrentStatus>>,
    rng: u64,
    hs_failures: BTreeMap<&'static str, u32>,
    last_connect_ms: u64,
}

fn tick_ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn send_cmd(p: &PeerConn, cmd: PeerCmd) -> bool {
    p.tx.try_send(cmd).is_ok()
}

fn prio_of(p: Option<FilePriority>) -> PiecePriority {
    match p {
        None | Some(FilePriority::Skip) => PiecePriority::Skip,
        Some(FilePriority::Normal) => PiecePriority::Normal,
        Some(FilePriority::High) => PiecePriority::High,
    }
}

/// Storage root: the save path, plus the torrent name for a multi file torrent.
fn storage_root(save_path: &std::path::Path, meta: &Metainfo) -> io::Result<PathBuf> {
    if meta.info.multi_file {
        let name = storage::sanitise_path(std::slice::from_ref(&meta.info.name))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        Ok(save_path.join(name))
    } else {
        Ok(save_path.to_path_buf())
    }
}

/// What opening storage found.
struct Opened {
    storage: Arc<Storage>,
    have: Bitfield,
    /// Pieces still to hash, `None` when nothing needs hashing.
    check: Option<Bitfield>,
}

/// The download root a torrent was added under: its save path without the
/// chosen subdirectory. Storage refuses to touch anything outside it.
fn download_root_of(save_path: &std::path::Path, subdir: Option<&str>) -> PathBuf {
    let mut root = save_path.to_path_buf();
    if let Some(sub) = subdir {
        for _ in std::path::Path::new(sub).components() {
            if !root.pop() {
                return save_path.to_path_buf();
            }
        }
        if root.join(sub) != save_path {
            return save_path.to_path_buf();
        }
    }
    root
}

/// Opens storage and decides from resume data what must be hashed. Blocking.
///
/// With resume data whose file sizes and times all match, the saved bitfield
/// is trusted as is. Otherwise every piece not marked verified is hashed, and
/// so is every verified piece of a file whose size or time changed.
fn open_storage(
    save_path: &std::path::Path,
    subdir: Option<&str>,
    meta: &Metainfo,
    priorities: &[FilePriority],
    resume: Option<&ResumeData>,
) -> io::Result<Opened> {
    let files: Vec<(Vec<String>, u64)> = meta
        .info
        .files
        .iter()
        .map(|f| (f.path.clone(), f.length))
        .collect();
    let layout = Layout::new(&files, meta.info.piece_length)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let root = storage_root(save_path, meta)?;
    let any_existed = layout
        .files()
        .iter()
        .any(|(p, _)| std::fs::symlink_metadata(root.join(p)).is_ok())
        || std::fs::symlink_metadata(root.join(storage::parts_file_name(&meta.info_hash))).is_ok();
    let params = StorageParams {
        download_root: download_root_of(save_path, subdir),
        torrent_root: root,
        info_hash: meta.info_hash,
        priorities: priorities.to_vec(),
        owned_files: resume.map(|r| r.owned_files.clone()).unwrap_or_default(),
    };
    let storage = Arc::new(Storage::open(params, layout)?);
    let count = meta.info.piece_count();
    let saved = resume.and_then(|r| {
        (r.piece_count == count)
            .then(|| Bitfield::from_bytes(&r.bitfield, count).ok())
            .flatten()
    });
    let stats = storage.file_stats()?;
    let (have, check) = match (saved, resume) {
        _ if !any_existed => (Bitfield::new(count), None),
        (Some(bf), Some(r)) if stats == r.files => (bf, None),
        (Some(mut bf), Some(r)) => {
            let layout = storage.layout();
            for (i, now) in stats.iter().enumerate() {
                if r.files.get(i) == Some(now) {
                    continue;
                }
                if let Some((first, last)) = layout.file_pieces(i) {
                    for p in first..=last {
                        bf.unset(p);
                    }
                }
            }
            let mut check = Bitfield::new(count);
            for i in 0..count {
                if !bf.has(i) {
                    check.set(i);
                }
            }
            (bf, Some(check))
        }
        _ => (Bitfield::new(count), Some(Bitfield::full(count))),
    };
    Ok(Opened {
        storage,
        have,
        check,
    })
}

impl Drop for Torrent {
    fn drop(&mut self) {
        self.shared.release_paths(&self.ih);
    }
}

impl Torrent {
    /// Claims the absolute paths of the torrent's files for this torrent.
    fn claim_files(&self, meta: &Metainfo) -> Result<(), InfoHash> {
        let Ok(root) = storage_root(&self.save_path, meta) else {
            return Ok(());
        };
        let paths: Vec<PathBuf> = meta
            .info
            .files
            .iter()
            .filter_map(|f| storage::sanitise_path(&f.path).ok())
            .map(|p| root.join(p))
            .collect();
        self.shared.claim_paths(self.ih, &paths)
    }

    /// Builds the torrent, opening its storage when the metadata is known, and
    /// returns it with the receiver of its status.
    pub(crate) async fn new(
        shared: Arc<Shared>,
        setup: Setup,
    ) -> (
        Self,
        watch::Receiver<Arc<TorrentStatus>>,
        mpsc::Receiver<(PeerKey, PeerEvent)>,
        mpsc::UnboundedReceiver<Internal>,
    ) {
        let (events_tx, events_rx) = mpsc::channel(EVENT_QUEUE);
        let (internal_tx, internal_rx) = mpsc::unbounded_channel();
        let ih = setup
            .meta
            .as_ref()
            .map(|m| m.info_hash)
            .or(setup.magnet.as_ref().map(|m| m.info_hash))
            .unwrap_or(InfoHash([0; 20]));
        let mut tiers = setup
            .meta
            .as_ref()
            .map(|m| m.announce_tiers.clone())
            .unwrap_or_default();
        if let Some(m) = &setup.magnet
            && !m.trackers.is_empty()
            && tiers.is_empty()
        {
            tiers = m.trackers.iter().map(|t| vec![t.clone()]).collect();
        }
        let name = setup
            .meta
            .as_ref()
            .map(|m| m.info.name.clone())
            .or(setup.magnet.as_ref().and_then(|m| m.name.clone()))
            .unwrap_or_else(|| ih.to_hex());
        let mut seed = [0u8; 8];
        let _ = getrandom::fill(&mut seed);
        let resume = setup.resume;
        let (status_tx, status_rx) = watch::channel(Arc::new(placeholder(ih)));
        let mut t = Torrent {
            shared,
            ih,
            name,
            subdir: setup.subdir,
            save_path: setup.save_path,
            tiers,
            magnet: setup.magnet,
            private: setup.meta.as_ref().is_some_and(|m| m.info.private),
            comment: setup.meta.as_ref().and_then(|m| m.comment.clone()),
            paused: setup.paused,
            stopped_by_ratio: false,
            checking: false,
            error: None,
            ready: None,
            deferred: None,
            failed_meta: None,
            check_task: None,
            check_again: None,
            dht_task: None,
            serve: Arc::new(ServeState::default()),
            downloaded_base: resume.as_ref().map_or(0, |r| r.downloaded),
            uploaded_base: resume.as_ref().map_or(0, |r| r.uploaded),
            resume,
            buffers: HashMap::new(),
            hashing: HashSet::new(),
            contributors: HashMap::new(),
            suspects: HashMap::new(),
            strikes: HashMap::new(),
            banned: HashSet::new(),
            pending_haves: Vec::new(),
            peers: HashMap::new(),
            next_key: 1,
            book: HashMap::new(),
            connecting: 0,
            events_tx,
            internal_tx,
            choker: Choker::new(),
            last_choke_ms: 0,
            rechoke: false,
            meta_asm: None,
            meta_from: HashMap::new(),
            meta_suspects: Vec::new(),
            meta_solo_mode: false,
            meta_solo: None,
            trackers: Vec::new(),
            skipped_trackers: Vec::new(),
            announcing: false,
            announce_round: 0,
            next_announce_ms: 0,
            started_sent: false,
            completed_pending: false,
            announce_ok: false,
            min_interval_ms: ANNOUNCE_MIN_MS,
            dht_running: false,
            next_dht_ms: 0,
            downloaded: 0,
            uploaded_closed: 0,
            resume_dirty: false,
            last_resume_ms: 0,
            status_tx,
            rng: u64::from_le_bytes(seed) | 1,
            hs_failures: BTreeMap::new(),
            last_connect_ms: 0,
        };
        t.rebuild_trackers();
        if let Some(m) = t.magnet.clone() {
            for p in m.peers {
                t.learn(p);
            }
        }
        if let Some(meta) = setup.meta {
            let fresh = t.resume.as_ref().is_none_or(|r| r.files.is_empty());
            if t.paused && fresh {
                let prios = t.initial_priorities(meta.info.files.len());
                t.deferred = Some((meta, prios));
                t.resume_dirty = true;
                t.save_resume().await;
            } else {
                t.attach_metadata(Arc::new(meta)).await;
            }
        }
        t.publish();
        (t, status_rx, events_rx, internal_rx)
    }

    fn now(&self) -> u64 {
        self.shared.clock.now_ms()
    }

    fn random(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.rng;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn active(&self) -> bool {
        !self.paused && !self.stopped_by_ratio && self.error.is_none()
    }

    fn is_complete(&self) -> bool {
        self.ready.as_ref().is_some_and(|r| r.picker.is_complete())
    }

    fn state(&self) -> TorrentState {
        if self.error.is_some() {
            TorrentState::Error
        } else if self.paused {
            TorrentState::Paused
        } else if self.checking {
            TorrentState::Checking
        } else if self.ready.is_none() {
            TorrentState::FetchingMetadata
        } else if self.stopped_by_ratio {
            TorrentState::Stopped
        } else if self.is_complete() {
            TorrentState::Seeding
        } else {
            TorrentState::Downloading
        }
    }

    // Setup and metadata

    fn initial_priorities(&self, file_count: usize) -> Vec<FilePriority> {
        match &self.resume {
            Some(r) if r.file_priorities.len() == file_count => r.file_priorities.clone(),
            _ => vec![FilePriority::Normal; file_count],
        }
    }

    /// Opens storage for `meta`, deciding what to hash from the resume data.
    async fn attach_metadata(&mut self, meta: Arc<Metainfo>) {
        let file_count = meta.info.files.len();
        let priorities = self.initial_priorities(file_count);
        self.private = meta.info.private;
        self.comment = meta.comment.clone();
        self.name = meta.info.name.clone();
        if let Err(other) = self.claim_files(&meta) {
            self.error = Some(format!(
                "its files would overlap with torrent {other}, which is in the same place"
            ));
            self.failed_meta = Some(meta);
            return;
        }
        let (m, sp, sub, pr, rd) = (
            Arc::clone(&meta),
            self.save_path.clone(),
            self.subdir.clone(),
            priorities.clone(),
            self.resume.clone(),
        );
        let opened = tokio::task::spawn_blocking(move || {
            open_storage(&sp, sub.as_deref(), &m, &pr, rd.as_ref())
        })
        .await;
        let opened = match opened.map_err(io::Error::other).and_then(|r| r) {
            Ok(o) => o,
            Err(e) => {
                self.error = Some(format!("opening files: {e}"));
                self.failed_meta = Some(meta);
                return;
            }
        };
        // Built for real by rebuild_picker below, once priorities are in place.
        let picker = Picker::new(0, 0, 0, &Bitfield::new(0));
        *self
            .serve
            .storage
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&opened.storage));
        let mut ready = Ready {
            meta,
            storage: opened.storage,
            picker,
            priorities,
            file_have: Vec::new(),
            wanted_bytes: 0,
        };
        rebuild_picker(&mut ready, &opened.have);
        self.ready = Some(ready);
        self.refresh_have();
        if let Some(check) = opened.check {
            self.start_check(Some(check));
        }
        // Peers connected while fetching metadata: their early bitfields count now.
        let keys: Vec<PeerKey> = self.peers.keys().copied().collect();
        for k in keys {
            self.adopt_early(k);
        }
    }

    /// Recomputes the shared have bitfield and the per file byte counts.
    fn refresh_have(&mut self) {
        let Some(r) = self.ready.as_mut() else {
            return;
        };
        let have = r.picker.have().clone();
        let layout = r.storage.layout();
        let mut file_have = vec![0u64; layout.files().len()];
        for i in have.iter_set() {
            for s in layout.spans(i, 0, layout.piece_size(i)) {
                if let Some(f) = file_have.get_mut(s.file_index) {
                    *f += u64::from(s.len);
                }
            }
        }
        r.file_have = file_have;
        *self
            .serve
            .have
            .write()
            .unwrap_or_else(PoisonError::into_inner) = have;
    }

    fn start_check(&mut self, only: Option<Bitfield>) {
        let Some(r) = self.ready.as_ref() else {
            return;
        };
        self.checking = true;
        let storage = Arc::clone(&r.storage);
        let hashes = Arc::new(r.meta.info.pieces.clone());
        let tx = self.internal_tx.clone();
        self.check_again = Some(only.clone());
        self.check_task = Some(tokio::spawn(async move {
            let res = verify_all(storage, hashes, only).await;
            let _ = tx.send(Internal::Checked(res));
        }));
    }

    /// Stops background work (a hash check, a DHT lookup) on Pause or Remove.
    fn abort_tasks(&mut self) {
        if let Some(t) = self.check_task.take() {
            t.abort();
            self.checking = false;
        }
        if let Some(t) = self.dht_task.take() {
            t.abort();
            self.dht_running = false;
        }
    }

    fn on_checked(&mut self, res: io::Result<Bitfield>) {
        self.checking = false;
        self.check_task = None;
        self.check_again = None;
        let found = match res {
            Ok(bf) => bf,
            Err(e) => {
                self.error = Some(format!("checking files: {e}"));
                return;
            }
        };
        let Some(r) = self.ready.as_mut() else {
            return;
        };
        let mut have = r.picker.have().clone();
        for i in found.iter_set() {
            if !have.has(i) {
                have.set(i);
                // Peers learn about pieces found on disk like any other.
                self.pending_haves.push(i);
            }
        }
        rebuild_picker(r, &have);
        for (k, p) in &self.peers {
            if let Some(bf) = &p.bitfield {
                r.picker.peer_bitfield(*k, bf);
            }
        }
        for p in self.peers.values_mut() {
            p.inflight = 0;
        }
        self.drop_all_buffers();
        self.refresh_have();
        self.resume_dirty = true;
        self.update_interest_all(false);
        if self.is_complete() {
            self.on_complete(false);
        }
    }

    /// Re-evaluates our interest in every peer (only those we are interested
    /// in, with `only_interested`, when interest can only drop).
    fn update_interest_all(&mut self, only_interested: bool) {
        let keys: Vec<PeerKey> = self
            .peers
            .iter()
            .filter(|(_, p)| !only_interested || p.am_interested)
            .map(|(k, _)| *k)
            .collect();
        for k in keys {
            self.update_interest(k);
        }
    }

    fn drop_all_buffers(&mut self) {
        let keys: Vec<u32> = self.buffers.keys().copied().collect();
        for i in keys {
            self.drop_buffer(i);
        }
        self.contributors.clear();
    }

    /// Frees a piece buffer and its memory reservation.
    fn drop_buffer(&mut self, index: u32) -> Option<Vec<u8>> {
        let b = self.buffers.remove(&index)?;
        self.shared
            .piece_mem
            .fetch_sub(b.data.len(), Ordering::Relaxed);
        self.contributors.remove(&index);
        Some(b.data)
    }

    /// Opens (and reserves memory for) the buffer of a piece about to be
    /// requested, unless it is open already.
    fn open_buffer(&mut self, index: u32, now: u64) {
        let Some(r) = self.ready.as_ref() else {
            return;
        };
        if self.buffers.contains_key(&index) {
            return;
        }
        let size = r.storage.layout().piece_size(index) as usize;
        self.shared.piece_mem.fetch_add(size, Ordering::Relaxed);
        self.buffers.insert(
            index,
            PieceBuf {
                data: vec![0u8; size],
                touched_ms: now,
            },
        );
    }

    /// Frees buffers of pieces nobody has sent a block for in a long time
    /// (their requests timed out): the picker wants all their blocks again.
    fn expire_buffers(&mut self, now: u64) {
        let limit = tick_ms(limits::REQUEST_TIMEOUT) * 2;
        let stale: Vec<u32> = self
            .buffers
            .iter()
            .filter(|(i, b)| !self.hashing.contains(i) && now.saturating_sub(b.touched_ms) > limit)
            .map(|(i, _)| *i)
            .collect();
        for i in stale {
            self.drop_buffer(i);
            if let Some(r) = self.ready.as_mut() {
                r.picker.piece_failed(i);
            }
        }
    }

    /// Sends `cancel` for released or duplicate requests, one message per peer.
    fn send_cancels(&mut self, cancels: Vec<(PeerKey, BlockRef)>) {
        let mut per_peer: HashMap<PeerKey, Vec<BlockRef>> = HashMap::new();
        for (k, b) in cancels {
            per_peer.entry(k).or_default().push(b);
        }
        for (k, blocks) in per_peer {
            if let Some(p) = self.peers.get_mut(&k) {
                p.inflight = p.inflight.saturating_sub(blocks.len());
                let _ = p.tx.try_send(PeerCmd::Cancel(blocks));
            }
        }
    }

    // The task loop

    /// Runs until removed or shut down.
    pub(crate) async fn run(
        mut self,
        mut cmds: mpsc::Receiver<TorrentCmd>,
        mut events: mpsc::Receiver<(PeerKey, PeerEvent)>,
        mut internal: mpsc::UnboundedReceiver<Internal>,
    ) {
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                cmd = cmds.recv() => {
                    let Some(cmd) = cmd else { break };
                    if self.on_cmd(cmd, &mut internal).await {
                        return;
                    }
                    self.publish();
                }
                Some((k, ev)) = events.recv() => {
                    self.on_event(k, ev).await;
                    // Drain a batch while we are here.
                    for _ in 0..256 {
                        match events.try_recv() {
                            Ok((k, ev)) => self.on_event(k, ev).await,
                            Err(_) => break,
                        }
                    }
                }
                Some(msg) = internal.recv() => self.on_internal(msg).await,
                _ = tick.tick() => {
                    self.on_tick().await;
                    self.publish();
                }
            }
        }
        self.shutdown(&mut internal).await;
    }

    async fn on_cmd(
        &mut self,
        cmd: TorrentCmd,
        internal: &mut mpsc::UnboundedReceiver<Internal>,
    ) -> bool {
        match cmd {
            TorrentCmd::Pause(reply) => {
                if !self.paused {
                    self.paused = true;
                    self.abort_tasks();
                    self.stop_activity();
                    self.resume_dirty = true;
                    self.save_resume().await;
                }
                self.publish();
                let _ = reply.send(());
            }
            TorrentCmd::Resume(reply) => {
                if let Some((meta, prios)) = self.deferred.take() {
                    self.paused = false;
                    if let Some(r) = self.resume.as_mut() {
                        r.file_priorities = prios;
                    } else {
                        self.resume = Some(self.resume_data(Vec::new(), 0, Vec::new(), prios));
                    }
                    self.attach_metadata(Arc::new(meta)).await;
                    self.paused = true;
                }
                self.retry_after_error().await;
                if let Some(only) = self.check_again.take()
                    && self.check_task.is_none()
                {
                    self.start_check(only);
                }
                if self.paused || self.stopped_by_ratio {
                    self.paused = false;
                    self.stopped_by_ratio = false;
                    self.started_sent = false;
                    self.announce_round += 1;
                    self.announcing = false;
                    self.next_announce_ms = 0;
                    self.next_dht_ms = 0;
                    self.resume_dirty = true;
                    self.last_connect_ms = 0;
                    for e in self.book.values_mut() {
                        e.next_try_ms = 0;
                    }
                }
                self.publish();
                let _ = reply.send(());
            }
            TorrentCmd::Recheck(reply) => {
                self.retry_after_error().await;
                if self.ready.is_some() && !self.checking {
                    self.drop_all_buffers();
                    if let Some(r) = self.ready.as_mut() {
                        let count = r.meta.info.piece_count();
                        rebuild_picker(r, &Bitfield::new(count));
                    }
                    self.refresh_have();
                    self.start_check(None);
                }
                self.publish();
                let _ = reply.send(());
            }
            TorrentCmd::SetPriorities(files, reply) => {
                let r = self.set_priorities(files).await;
                self.publish();
                let _ = reply.send(r);
            }
            TorrentCmd::AddPeers(addrs, reply) => {
                for a in addrs {
                    self.learn(a);
                    if let Some(e) = self.book.get_mut(&a) {
                        e.next_try_ms = 0;
                        e.failures = 0;
                    }
                }
                self.last_connect_ms = 0;
                if self.active() {
                    self.connect_more();
                }
                let _ = reply.send(());
            }
            TorrentCmd::Settings(reply) => {
                self.rebuild_trackers();
                self.check_ratio();
                self.publish();
                let _ = reply.send(());
            }
            TorrentCmd::Inbound(est, slot) => self.accept(*est, slot),
            TorrentCmd::Remove { delete_data, reply } => {
                self.abort_tasks();
                self.close_all();
                self.announce_stopped();
                self.wait_hashing(internal).await;
                self.drop_all_buffers();
                resume::remove(&self.shared.data_dir, &self.ih).await;
                let mut result = Ok(());
                if delete_data && let Some(r) = &self.ready {
                    let s = Arc::clone(&r.storage);
                    result = match tokio::task::spawn_blocking(move || s.delete_files()).await {
                        Ok(Ok(())) => Ok(()),
                        Ok(Err(e)) => Err(format!("removed, but some files were not deleted: {e}")),
                        Err(e) => Err(format!("removed, but deleting files failed: {e}")),
                    };
                }
                let _ = reply.send(result);
                return true;
            }
            TorrentCmd::Shutdown(reply) => {
                self.shutdown(internal).await;
                let _ = reply.send(());
                return true;
            }
        }
        false
    }

    /// Resume and Recheck clear an error and try again what failed: opening
    /// the files, or the disk write that stopped the torrent.
    async fn retry_after_error(&mut self) {
        if self.error.take().is_none() {
            return;
        }
        if self.ready.is_none()
            && let Some(meta) = self.failed_meta.take()
        {
            self.attach_metadata(meta).await;
        }
    }

    async fn shutdown(&mut self, internal: &mut mpsc::UnboundedReceiver<Internal>) {
        self.abort_tasks();
        self.close_all();
        self.wait_hashing(internal).await;
        self.drop_all_buffers();
        self.resume_dirty = true;
        self.save_resume().await;
        if self.started_sent
            && let Some(h) = self.announce_stopped()
        {
            let _ = h.await;
        }
    }

    /// Waits (briefly) for hash and write jobs in flight, so resume data
    /// written next matches the files.
    async fn wait_hashing(&mut self, internal: &mut mpsc::UnboundedReceiver<Internal>) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !self.hashing.is_empty() {
            match tokio::time::timeout_at(deadline, internal.recv()).await {
                Ok(Some(Internal::Hashed {
                    index,
                    ok,
                    write,
                    data,
                })) => self.on_hashed(index, ok, write, data),
                Ok(Some(_)) => {}
                _ => break,
            }
        }
    }

    fn stop_activity(&mut self) {
        self.close_all();
        // A round still running belongs to the old session of this torrent.
        self.announce_round += 1;
        self.announcing = false;
        if self.started_sent {
            self.announce_stopped();
            self.started_sent = false;
        }
    }

    fn close_all(&mut self) {
        for p in self.peers.values() {
            let _ = p.tx.try_send(PeerCmd::Close);
        }
    }

    // Peers

    /// Adds an address the user gave (a command, a magnet's `x.pe`): taken
    /// as is.
    fn learn(&mut self, addr: SocketAddr) {
        self.learn_peer(addr, false, true);
    }

    /// Adds an address from the swarm (tracker, PEX, DHT, an inbound peer's
    /// listen port). `seed` marks it as a known seed.
    fn learn_swarm(&mut self, addr: SocketAddr, seed: bool) {
        self.learn_peer(addr, seed, false);
    }

    fn learn_peer(&mut self, addr: SocketAddr, seed: bool, trusted: bool) {
        if addr.port() == 0 || addr.ip().is_unspecified() || self.is_self(addr) {
            return;
        }
        if !trusted && !swarm_addr_ok(&addr, self.shared.net().bind_address) {
            return;
        }
        if let Some(e) = self.book.get_mut(&addr) {
            e.seed |= seed;
            return;
        }
        if self.book.len() >= BOOK_MAX && !self.evict_one() {
            return;
        }
        let added_ms = self.now();
        self.book.insert(
            addr,
            BookEntry {
                seed,
                added_ms,
                ..BookEntry::default()
            },
        );
    }

    /// Makes room in a full address book: drops the entry with the most
    /// failures, the oldest among equals, never one in use. False when all
    /// are in use.
    fn evict_one(&mut self) -> bool {
        let victim = self
            .book
            .iter()
            .filter(|(_, e)| !e.connected && !e.connecting)
            .max_by_key(|(_, e)| (e.failures, std::cmp::Reverse(e.added_ms)))
            .map(|(a, _)| *a);
        match victim {
            Some(a) => {
                self.book.remove(&a);
                true
            }
            None => false,
        }
    }

    /// While seeding: false when every tracker that answered reports no
    /// leechers, so there is nobody to dial.
    fn leechers_may_exist(&self) -> bool {
        let answered: Vec<Option<u32>> = self
            .trackers
            .iter()
            .filter(|t| t.status == "ok")
            .map(|t| t.leechers)
            .collect();
        answered.is_empty() || answered.iter().any(|l| l.is_none_or(|n| n > 0))
    }

    fn is_self(&self, addr: SocketAddr) -> bool {
        addr.port() == self.shared.listen_port
            && (addr.ip().is_loopback() || self.shared.settings().bind_address == Some(addr.ip()))
    }

    fn connect_more(&mut self) {
        if !self.active() || self.checking {
            return;
        }
        let complete = self.is_complete();
        if complete && !self.leechers_may_exist() {
            return;
        }
        let now = self.now();
        let net = self.shared.net();
        let mut slots =
            limits::PEERS_PER_TORRENT.saturating_sub(self.peers.len() + self.connecting);
        let mut cands: Vec<SocketAddr> = self
            .book
            .iter()
            .filter(|(a, e)| {
                !e.connected
                    && !e.connecting
                    && !(complete && e.seed)
                    && e.next_try_ms <= now
                    && !self.banned.contains(&a.ip())
                    && net.can_reach(a)
            })
            .map(|(a, _)| *a)
            .collect();
        cands.sort_by_key(|a| self.book.get(a).map_or(0, |e| e.failures));
        for addr in cands {
            if slots == 0 || self.connecting >= HALF_OPEN_MAX {
                break;
            }
            let Some(slot) = self.shared.try_slot(addr.ip()) else {
                continue;
            };
            slots -= 1;
            self.connecting += 1;
            if let Some(e) = self.book.get_mut(&addr) {
                e.connecting = true;
            }
            let shared = Arc::clone(&self.shared);
            let tx = self.internal_tx.clone();
            let ih = self.ih;
            let ours = self.ours();
            tokio::spawn(async move {
                let result = super::connect::connect(Arc::clone(&shared), addr, ih, ours)
                    .await
                    .map(Box::new);
                if let Err(e) = &result {
                    shared.record_failure(e.cause());
                }
                let result = result.map_err(|e| e.cause());
                let _ = tx.send(Internal::Dialed { addr, result, slot });
            });
        }
    }

    fn ours(&self) -> Ours {
        Ours {
            peer_id: self.shared.peer_id,
            dht: self.shared.dht().is_some() && !self.private,
        }
    }

    fn on_dialed(
        &mut self,
        addr: SocketAddr,
        result: Result<Box<Established>, &'static str>,
        slot: PeerSlot,
    ) {
        self.connecting = self.connecting.saturating_sub(1);
        let now = self.now();
        let entry = self.book.entry(addr).or_default();
        entry.connecting = false;
        match result {
            Ok(est) => {
                if !self.add_peer(*est, slot) {
                    let e = self.book.entry(addr).or_default();
                    e.failures += 1;
                    e.next_try_ms = now + backoff(e.failures);
                }
            }
            Err(cause) => {
                *self.hs_failures.entry(cause).or_insert(0) += 1;
                entry.failures += 1;
                entry.next_try_ms = now + backoff(entry.failures);
            }
        }
    }

    fn accept(&mut self, est: Established, slot: PeerSlot) {
        if !self.active() || self.peers.len() >= limits::PEERS_PER_TORRENT {
            return;
        }
        self.add_peer(est, slot);
    }

    /// Starts the connection task for an established peer. False when refused.
    fn add_peer(&mut self, est: Established, slot: PeerSlot) -> bool {
        if !self.active()
            || self.banned.contains(&est.addr.ip())
            || est.peer_id == self.shared.peer_id
            || self.peers.values().any(|p| p.peer_id == est.peer_id)
        {
            if est.peer_id == self.shared.peer_id {
                self.book.remove(&est.addr);
            }
            return false;
        }
        let key = self.next_key;
        self.next_key += 1;
        let (tx, rx) = mpsc::channel(PEER_QUEUE);
        let stats = Arc::new(ConnStats::default());
        let mut first = Vec::new();
        let have = self
            .serve
            .have
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if self.ready.is_some() && have.count() > 0 {
            first.push(Message::Bitfield(have.as_bytes().to_vec()));
        }
        if est.extensions {
            let size = self.ready.as_ref().map(|r| r.meta.info_bytes.len() as u64);
            let hs = ExtHandshake::ours(size, self.shared.listen_port, self.private);
            first.push(Message::Extended {
                id: ext::EXT_HANDSHAKE_ID,
                payload: hs.encode(),
            });
        }
        if est.dht
            && !self.private
            && let Some(port) = self.shared.dht().map(|d| d.local_addr().port())
        {
            first.push(Message::Port(port));
        }
        let count = self.ready.as_ref().map_or(
            u32::try_from(limits::METADATA_MAX / 20).unwrap_or(u32::MAX),
            |r| r.meta.info.piece_count(),
        );
        let ctx = ConnCtx {
            key,
            events: self.events_tx.clone(),
            cmds: rx,
            stats: Arc::clone(&stats),
            serve: Arc::clone(&self.serve),
            limits: Arc::clone(&self.shared.limits),
            clock: self.shared.clock,
            max_message_len: max_message_len(count),
            first,
        };
        let addr = est.addr;
        let peer = PeerConn {
            _slot: slot,
            addr,
            listen_addr: (!est.incoming).then_some(addr),
            tx,
            stats,
            incoming: est.incoming,
            transport: est.transport,
            encrypted: est.encrypted(),
            peer_id: est.peer_id,
            client: client_from_id(&est.peer_id),
            bitfield: self
                .ready
                .as_ref()
                .map(|r| Bitfield::new(r.meta.info.piece_count())),
            early_bitfield: None,
            early_haves: Vec::new(),
            am_choking: true,
            am_interested: false,
            peer_choking: true,
            peer_interested: false,
            inflight: 0,
            last_block_ms: self.now(),
            unchoked_us_ms: 0,
            ext: None,
            pex_sent: HashSet::new(),
            pex_last_ms: None,
            pex_recv_ms: None,
            meta_request: None,
            meta_retry_ms: 0,
        };
        if !est.incoming {
            let e = self.book.entry(addr).or_default();
            e.connected = true;
            e.failures = 0;
        }
        self.peers.insert(key, peer);
        tokio::spawn(conn::run(est, ctx));
        true
    }

    fn close_peer(&mut self, key: PeerKey) {
        if let Some(p) = self.peers.get(&key) {
            let _ = p.tx.try_send(PeerCmd::Close);
        }
    }

    fn on_closed(&mut self, key: PeerKey, reason: &CloseReason) {
        let Some(p) = self.peers.remove(&key) else {
            return;
        };
        self.uploaded_closed += p.stats.totals().1;
        if let Some(r) = self.ready.as_mut() {
            r.picker.peer_gone(key);
        }
        let now = self.now();
        let seed = p.bitfield.as_ref().is_some_and(Bitfield::is_complete);
        if !p.incoming
            && let Some(e) = self.book.get_mut(&p.addr)
        {
            e.connected = false;
            e.seed |= seed;
            if *reason != CloseReason::Closed {
                e.failures += 1;
            }
            e.next_try_ms = now + backoff(e.failures.max(1));
        }
        if let Some(l) = p.listen_addr
            && p.incoming
        {
            self.learn_swarm(l, seed);
        }
        self.rechoke = true;
    }

    // Peer events

    async fn on_event(&mut self, key: PeerKey, ev: PeerEvent) {
        if let PeerEvent::Closed(reason) = &ev {
            self.on_closed(key, reason);
            return;
        }
        if !self.peers.contains_key(&key) {
            return;
        }
        let now = self.now();
        match ev {
            PeerEvent::Choke => {
                let mut released = false;
                if let Some(p) = self.peers.get_mut(&key) {
                    p.peer_choking = true;
                    p.inflight = 0;
                    released = true;
                }
                if released
                    && let Some(r) = self.ready.as_mut()
                    && let Some(p) = self.peers.get(&key)
                {
                    r.picker.peer_gone(key);
                    if let Some(bf) = &p.bitfield {
                        r.picker.peer_bitfield(key, bf);
                    }
                }
            }
            PeerEvent::Unchoke => {
                if let Some(p) = self.peers.get_mut(&key) {
                    p.peer_choking = false;
                    p.unchoked_us_ms = now;
                    p.last_block_ms = now;
                }
                self.fill(key);
            }
            PeerEvent::Interested => {
                if let Some(p) = self.peers.get_mut(&key) {
                    p.peer_interested = true;
                }
                self.rechoke = true;
                // A free upload slot goes to a new interested peer at once,
                // rather than at the next choker round.
                let unchoked = self.peers.values().filter(|p| !p.am_choking).count();
                if unchoked <= REGULAR_SLOTS && self.active() && self.ready.is_some() {
                    self.run_choker(now);
                }
            }
            PeerEvent::NotInterested => {
                if let Some(p) = self.peers.get_mut(&key) {
                    p.peer_interested = false;
                }
                self.rechoke = true;
            }
            PeerEvent::Have(i) => self.on_have(key, i),
            PeerEvent::Bitfield(raw) => self.on_bitfield(key, raw),
            PeerEvent::Block { index, begin, data } => self.on_block(key, index, begin, data),
            PeerEvent::ExtHandshake(h) => self.on_ext_handshake(key, h),
            PeerEvent::Metadata(m) => self.on_metadata_msg(key, m).await,
            PeerEvent::Pex(pex) => {
                // At most one ut_pex per minute per peer is taken (BEP 11),
                // so one peer cannot flood the address book.
                let fresh = self.peers.get_mut(&key).is_some_and(|p| {
                    let ok = p
                        .pex_recv_ms
                        .is_none_or(|t| now.saturating_sub(t) >= PEX_RECV_MIN_MS);
                    if ok {
                        p.pex_recv_ms = Some(now);
                    }
                    ok
                });
                if !self.private && fresh {
                    for (i, a) in pex.added.into_iter().enumerate() {
                        let flags = pex.added_flags.get(i).copied().unwrap_or(0);
                        self.learn_swarm(a, flags & PEX_FLAG_SEED != 0);
                    }
                }
            }
            PeerEvent::Port(port) => {
                if let (Some(dht), Some(p)) = (self.shared.dht(), self.peers.get(&key))
                    && !self.private
                    && port != 0
                {
                    let addr = SocketAddr::new(p.addr.ip(), port);
                    tokio::spawn(async move { dht.add_node(addr).await });
                }
            }
            PeerEvent::Closed(_) => {}
        }
    }

    fn on_have(&mut self, key: PeerKey, index: u32) {
        let Some(r) = self.ready.as_mut() else {
            if let Some(p) = self.peers.get_mut(&key)
                && p.early_haves.len() < EARLY_HAVES_MAX
            {
                p.early_haves.push(index);
            }
            return;
        };
        if index >= r.meta.info.piece_count() {
            self.close_peer(key);
            return;
        }
        if let Some(p) = self.peers.get_mut(&key)
            && let Some(bf) = p.bitfield.as_mut()
        {
            bf.set(index);
            r.picker.peer_have(key, index);
        }
        self.update_interest(key);
        self.drop_if_both_seeds(key);
    }

    fn on_bitfield(&mut self, key: PeerKey, raw: Vec<u8>) {
        let Some(r) = self.ready.as_mut() else {
            if let Some(p) = self.peers.get_mut(&key) {
                p.early_bitfield = Some(raw);
            }
            return;
        };
        let Ok(bf) = Bitfield::from_bytes(&raw, r.meta.info.piece_count()) else {
            self.close_peer(key);
            return;
        };
        r.picker.peer_bitfield(key, &bf);
        if let Some(p) = self.peers.get_mut(&key) {
            p.bitfield = Some(bf);
        }
        self.update_interest(key);
        self.drop_if_both_seeds(key);
    }

    /// After metadata arrives: replay what a peer told us before.
    fn adopt_early(&mut self, key: PeerKey) {
        let Some(count) = self.ready.as_ref().map(|r| r.meta.info.piece_count()) else {
            return;
        };
        let (raw, haves) = match self.peers.get_mut(&key) {
            Some(p) => {
                p.bitfield = Some(Bitfield::new(count));
                (p.early_bitfield.take(), std::mem::take(&mut p.early_haves))
            }
            None => return,
        };
        if let Some(raw) = raw {
            self.on_bitfield(key, raw);
        }
        for h in haves {
            self.on_have(key, h);
        }
        self.update_interest(key);
    }

    fn drop_if_both_seeds(&mut self, key: PeerKey) {
        if !self.is_complete() {
            return;
        }
        let seed = self
            .peers
            .get(&key)
            .and_then(|p| p.bitfield.as_ref())
            .is_some_and(Bitfield::is_complete);
        if seed {
            self.close_peer(key);
        }
    }

    fn update_interest(&mut self, key: PeerKey) {
        let Some(r) = self.ready.as_ref() else {
            return;
        };
        let Some(p) = self.peers.get_mut(&key) else {
            return;
        };
        let want = p
            .bitfield
            .as_ref()
            .is_some_and(|bf| r.picker.interesting(bf))
            && !self.checking;
        if want != p.am_interested {
            p.am_interested = want;
            let cmd = if want {
                PeerCmd::Interested
            } else {
                PeerCmd::NotInterested
            };
            if !send_cmd(p, cmd) {
                let _ = p.tx.try_send(PeerCmd::Close);
            }
        }
        if want {
            self.fill(key);
        }
    }

    fn pipeline(p: &PeerConn, now: u64) -> usize {
        let (down, _) = p.stats.rates(now);
        let by_rate = usize::try_from(down / u64::from(BLOCK_SIZE)).unwrap_or(PIPELINE_MAX);
        let cap = p
            .ext
            .as_ref()
            .and_then(|e| e.reqq)
            .map_or(PIPELINE_MAX, |q| (q as usize).max(limits::PIPELINE_DEPTH));
        by_rate.clamp(limits::PIPELINE_DEPTH, PIPELINE_MAX).min(cap)
    }

    /// Tops up a peer's request pipeline from the picker.
    fn fill(&mut self, key: PeerKey) {
        if self.checking || !self.active() {
            return;
        }
        let now = self.now();
        let random = self.random();
        let Some(r) = self.ready.as_mut() else {
            return;
        };
        // Room for at least one more whole piece, or no new requests. A pick
        // can open a few pieces at once, so the cap may be passed by at most
        // one pipeline's worth.
        let mem_full = self.shared.piece_mem.load(Ordering::Relaxed)
            + r.meta.info.piece_length as usize
            > limits::PIECE_BUFFER_MAX;
        let Some(p) = self.peers.get_mut(&key) else {
            return;
        };
        if p.peer_choking || !p.am_interested || mem_full {
            return;
        }
        let depth = Self::pipeline(p, now);
        if p.inflight >= depth {
            return;
        }
        let Some(bf) = p.bitfield.as_ref() else {
            return;
        };
        let blocks = r.picker.pick(key, bf, depth - p.inflight, now, random);
        if blocks.is_empty() {
            return;
        }
        p.inflight += blocks.len();
        let pieces: HashSet<u32> = blocks.iter().map(|b| b.index).collect();
        if !send_cmd(p, PeerCmd::Request(blocks)) {
            let _ = p.tx.try_send(PeerCmd::Close);
        }
        for i in pieces {
            self.open_buffer(i, now);
        }
    }

    fn on_block(&mut self, key: PeerKey, index: u32, begin: u32, data: Vec<u8>) {
        let now = self.now();
        let ip = match self.peers.get_mut(&key) {
            Some(p) => {
                p.inflight = p.inflight.saturating_sub(1);
                p.last_block_ms = now;
                p.addr.ip()
            }
            None => return,
        };
        self.downloaded += data.len() as u64;
        let Some(r) = self.ready.as_mut() else {
            return;
        };
        let length = u32::try_from(data.len()).unwrap_or(u32::MAX);
        let block = BlockRef {
            index,
            begin,
            length,
        };
        let got = r.picker.block_received(key, block);
        if got.duplicate {
            self.fill(key);
            return;
        }
        self.send_cancels(got.cancel_at);
        self.open_buffer(index, now);
        if let Some(buf) = self.buffers.get_mut(&index) {
            buf.touched_ms = now;
            let start = begin as usize;
            if let Some(dst) = buf.data.get_mut(start..start + data.len()) {
                dst.copy_from_slice(&data);
            }
        }
        self.contributors
            .entry(index)
            .or_default()
            .insert(begin, (key, ip));
        if let Some(done) = got.piece_complete {
            self.hash_piece(done);
        }
        self.fill(key);
    }

    fn hash_piece(&mut self, index: u32) {
        let Some(r) = self.ready.as_ref() else {
            return;
        };
        let Some(expected) = r.meta.info.pieces.get(index as usize).copied() else {
            return;
        };
        // The memory stays reserved until the hash job hands the buffer back.
        let Some(data) = self.buffers.remove(&index).map(|b| b.data) else {
            return;
        };
        self.hashing.insert(index);
        let storage = Arc::clone(&r.storage);
        let tx = self.internal_tx.clone();
        tokio::task::spawn_blocking(move || {
            let got: [u8; 20] = Sha1::digest(&data).into();
            let ok = got == expected;
            let write = if ok {
                storage.write_piece(index, &data)
            } else {
                Ok(())
            };
            let _ = tx.send(Internal::Hashed {
                index,
                ok,
                write,
                data,
            });
        });
    }

    fn on_hashed(&mut self, index: u32, ok: bool, write: io::Result<()>, data: Vec<u8>) {
        self.hashing.remove(&index);
        self.shared
            .piece_mem
            .fetch_sub(data.len(), Ordering::Relaxed);
        let contributors = self.contributors.remove(&index).unwrap_or_default();
        let Some(r) = self.ready.as_mut() else {
            return;
        };
        if let Err(e) = write {
            r.picker.piece_failed(index);
            self.error = Some(format!("writing piece {index}: {e}"));
            self.stop_activity();
            return;
        }
        if !ok {
            r.picker.piece_failed(index);
            let ips: HashSet<IpAddr> = contributors.values().map(|(_, ip)| *ip).collect();
            if ips.len() == 1 {
                for ip in ips {
                    self.strike(ip);
                }
            } else {
                let list = contributors
                    .iter()
                    .filter_map(|(begin, (_, ip))| {
                        let end = data.len().min(*begin as usize + BLOCK_SIZE as usize);
                        let block = data.get(*begin as usize..end)?;
                        Some((*begin, *ip, Sha1::digest(block).into()))
                    })
                    .collect();
                self.suspects.insert(index, list);
            }
            return;
        }
        // Smart ban: a peer whose block differed from the verified data lied.
        if let Some(list) = self.suspects.remove(&index) {
            let mut liars = HashSet::new();
            for (begin, ip, hash) in list {
                let end = data.len().min(begin as usize + BLOCK_SIZE as usize);
                if let Some(block) = data.get(begin as usize..end) {
                    let good: [u8; 20] = Sha1::digest(block).into();
                    if good != hash {
                        liars.insert(ip);
                    }
                }
            }
            for ip in liars {
                self.strike(ip);
            }
        }
        let Some(r) = self.ready.as_mut() else {
            return;
        };
        r.picker.piece_verified(index);
        let layout = r.storage.layout();
        for s in layout.spans(index, 0, layout.piece_size(index)) {
            if let Some(f) = r.file_have.get_mut(s.file_index) {
                *f += u64::from(s.len);
            }
        }
        self.serve
            .have
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .set(index);
        self.pending_haves.push(index);
        self.resume_dirty = true;
        let complete = r.picker.is_complete();
        // Drop interest in peers that have nothing more for us.
        self.update_interest_all(true);
        if complete {
            self.on_complete(true);
        }
    }

    fn strike(&mut self, ip: IpAddr) {
        let n = self.strikes.entry(ip).or_insert(0);
        *n += 1;
        if *n >= limits::BAD_PIECES_BAN {
            self.banned.insert(ip);
            let keys: Vec<PeerKey> = self
                .peers
                .iter()
                .filter(|(_, p)| p.addr.ip() == ip)
                .map(|(k, _)| *k)
                .collect();
            for k in keys {
                self.close_peer(k);
            }
        }
    }

    /// Sends the `have` messages batched since the last tick.
    fn flush_haves(&mut self) {
        if self.pending_haves.is_empty() {
            return;
        }
        let haves = std::mem::take(&mut self.pending_haves);
        for p in self.peers.values() {
            let theirs = p.bitfield.as_ref();
            let send: Vec<u32> = haves
                .iter()
                .copied()
                .filter(|i| theirs.is_none_or(|bf| !bf.has(*i)))
                .collect();
            if !send.is_empty() {
                let _ = p.tx.try_send(PeerCmd::Haves(send));
            }
        }
    }

    fn on_complete(&mut self, announce: bool) {
        // Peers learn we are a seed before seed to seed links are closed, so
        // they do not dial us again.
        self.flush_haves();
        if announce && self.started_sent {
            self.completed_pending = true;
            self.next_announce_ms = 0;
        }
        self.resume_dirty = true;
        let seeds: Vec<PeerKey> = self
            .peers
            .iter()
            .filter(|(_, p)| p.bitfield.as_ref().is_some_and(Bitfield::is_complete))
            .map(|(k, _)| *k)
            .collect();
        for k in seeds {
            self.close_peer(k);
        }
        self.rechoke = true;
    }

    // Extensions

    fn on_ext_handshake(&mut self, key: PeerKey, h: ExtHandshake) {
        let Some(p) = self.peers.get_mut(&key) else {
            return;
        };
        if let Some(c) = &h.client {
            p.client = Some(c.clone());
        }
        if p.incoming
            && let Some(port) = h.listen_port.filter(|p| *p != 0)
        {
            p.listen_addr = Some(SocketAddr::new(p.addr.ip(), port));
        }
        p.ext = Some(h);
        self.request_metadata();
        self.send_pex(key, true);
    }

    /// A peer we may ask for metadata now: it offers ut_metadata with a
    /// size, and is not waiting out a reject or timeout.
    fn meta_size_of(p: &PeerConn, now: u64) -> Option<u64> {
        let e = p.ext.as_ref()?;
        e.id_for(UT_METADATA)?;
        (p.meta_retry_ms <= now)
            .then_some(e.metadata_size)
            .flatten()
    }

    /// Keeps an assembler whose size some usable peer still offers; else
    /// starts over with the size another usable peer offers.
    fn ensure_assembler(&mut self, now: u64) {
        if self.ready.is_some() {
            return;
        }
        let sizes: Vec<u64> = self
            .peers
            .values()
            .filter_map(|p| Self::meta_size_of(p, now))
            .collect();
        if let Some(asm) = &self.meta_asm
            && sizes.contains(&asm.size())
        {
            return;
        }
        if self.meta_asm.is_some() && sizes.is_empty() {
            // Keep what we have until somebody can continue it.
            return;
        }
        self.meta_asm = None;
        self.meta_from.clear();
        for size in sizes {
            if let Ok(asm) = MetadataAssembler::new(size) {
                self.meta_asm = Some(asm);
                return;
            }
        }
    }

    fn request_metadata(&mut self) {
        if self.ready.is_some() || !self.active() {
            return;
        }
        let now = self.now();
        self.ensure_assembler(now);
        let Some(asm) = self.meta_asm.as_ref() else {
            return;
        };
        let mut taken: HashSet<u32> = self
            .peers
            .values()
            .filter_map(|p| p.meta_request.map(|(i, _)| i))
            .collect();
        // Pieces asked for long enough ago may be asked of a second peer.
        let slow: HashSet<u32> = self
            .peers
            .values()
            .filter_map(|p| p.meta_request)
            .filter(|(_, t)| now.saturating_sub(*t) >= METADATA_DUP_MS)
            .map(|(i, _)| i)
            .collect();
        let size = asm.size();
        let count = asm.piece_count();
        let missing: Vec<u32> = (0..count).filter(|i| !asm.has(*i)).collect();
        if self.meta_solo_mode {
            let usable = |k: &PeerKey| {
                self.peers
                    .get(k)
                    .is_some_and(|p| Self::meta_size_of(p, now) == Some(size))
            };
            if !self.meta_solo.is_some_and(|k| usable(&k)) {
                let mut keys: Vec<PeerKey> = self.peers.keys().copied().filter(usable).collect();
                keys.sort_unstable();
                self.meta_solo = keys.first().copied();
            }
        }
        let solo = self.meta_solo.filter(|_| self.meta_solo_mode);
        for (key, p) in self.peers.iter_mut() {
            if p.meta_request.is_some() || Self::meta_size_of(p, now) != Some(size) {
                continue;
            }
            if solo.is_some_and(|k| k != *key) {
                continue;
            }
            let Some(id) = p.ext.as_ref().and_then(|e| e.id_for(UT_METADATA)) else {
                continue;
            };
            let pick = missing
                .iter()
                .copied()
                .find(|i| !taken.contains(i))
                .or_else(|| missing.iter().copied().find(|i| slow.contains(i)));
            let Some(piece) = pick else {
                continue;
            };
            taken.insert(piece);
            p.meta_request = Some((piece, now));
            let _ = p.tx.try_send(PeerCmd::Extended {
                id,
                payload: MetadataMsg::Request { piece }.encode(),
            });
        }
    }

    async fn on_metadata_msg(&mut self, key: PeerKey, m: MetadataMsg) {
        match m {
            MetadataMsg::Request { piece } => {
                let Some(p) = self.peers.get(&key) else {
                    return;
                };
                let Some(id) = p.ext.as_ref().and_then(|e| e.id_for(UT_METADATA)) else {
                    return;
                };
                let reply = match &self.ready {
                    Some(r) => match ext::metadata_piece(&r.meta.info_bytes, piece) {
                        Some(data) => MetadataMsg::Data {
                            piece,
                            total_size: r.meta.info_bytes.len() as u64,
                            data: data.to_vec(),
                        },
                        None => MetadataMsg::Reject { piece },
                    },
                    None => MetadataMsg::Reject { piece },
                };
                let _ = p.tx.try_send(PeerCmd::Extended {
                    id,
                    payload: reply.encode(),
                });
            }
            MetadataMsg::Reject { .. } => {
                let now = self.now();
                if let Some(p) = self.peers.get_mut(&key) {
                    p.meta_request = None;
                    p.meta_retry_ms = now + METADATA_RETRY_MS;
                }
                self.request_metadata();
            }
            MetadataMsg::Data {
                piece,
                total_size,
                data,
            } => {
                let ip = match self.peers.get_mut(&key) {
                    Some(p) => {
                        p.meta_request = None;
                        p.addr.ip()
                    }
                    None => return,
                };
                let Some(asm) = self.meta_asm.as_mut() else {
                    return;
                };
                if total_size != asm.size() {
                    // Another size than the round we run: not usable here.
                    self.request_metadata();
                    return;
                }
                let fresh = !asm.has(piece);
                if asm.insert(piece, &data).is_err() {
                    self.close_peer(key);
                    return;
                }
                if fresh {
                    let hash = Sha1::digest(&data).into();
                    self.meta_from.insert(piece, MetaPiece { ip, hash });
                }
                if asm.is_complete() {
                    let Some(asm) = self.meta_asm.take() else {
                        return;
                    };
                    match asm.finish(&self.ih) {
                        Ok(bytes) => {
                            self.judge_metadata(&bytes);
                            self.on_metadata(bytes).await;
                        }
                        Err(_) => {
                            let round: Vec<(u32, MetaPiece)> = self.meta_from.drain().collect();
                            let senders: HashSet<IpAddr> =
                                round.iter().map(|(_, m)| m.ip).collect();
                            if senders.len() == 1 {
                                // One sender for every piece: it lied.
                                for ip in senders {
                                    for _ in 0..limits::BAD_PIECES_BAN {
                                        self.strike(ip);
                                    }
                                }
                            } else {
                                // Someone lied, we do not know who yet: keep
                                // this round to judge once a copy passes.
                                self.meta_suspects.extend(round);
                                let excess =
                                    self.meta_suspects.len().saturating_sub(META_SUSPECTS_MAX);
                                self.meta_suspects.drain(..excess);
                            }
                            // From now on one peer at a time.
                            self.meta_solo_mode = true;
                            self.meta_solo = None;
                            self.request_metadata();
                        }
                    }
                } else {
                    self.request_metadata();
                }
            }
        }
    }

    /// With the metadata verified: every peer that sent a piece in a failed
    /// round that differs from the true copy is banned.
    fn judge_metadata(&mut self, info_bytes: &[u8]) {
        let mut liars = HashSet::new();
        for (piece, m) in std::mem::take(&mut self.meta_suspects) {
            let good: Option<[u8; 20]> =
                ext::metadata_piece(info_bytes, piece).map(|d| Sha1::digest(d).into());
            if good != Some(m.hash) {
                liars.insert(m.ip);
            }
        }
        for ip in liars {
            for _ in 0..limits::BAD_PIECES_BAN {
                self.strike(ip);
            }
        }
        self.meta_from.clear();
    }

    async fn on_metadata(&mut self, info_bytes: Vec<u8>) {
        let meta = match metainfo::from_info_bytes(&info_bytes) {
            Ok(mut m) => {
                m.announce_tiers = self.tiers.clone();
                m
            }
            Err(e) => {
                self.error = Some(format!("metadata from peers: {e}"));
                return;
            }
        };
        let bytes = resume::torrent_from_info(&info_bytes, &self.tiers);
        if let Err(e) = resume::save_torrent(&self.shared.data_dir, &self.ih, bytes).await {
            eprintln!("waypoint: saving torrent {}: {e}", self.ih);
        }
        self.magnet = None;
        self.attach_metadata(Arc::new(meta)).await;
        // A private flag in the metadata switches PEX and DHT off from now on.
        if self.private {
            self.dht_running = false;
        }
        self.resume_dirty = true;
        self.publish();
    }

    fn send_pex(&mut self, key: PeerKey, first: bool) {
        if self.private {
            return;
        }
        let now = self.now();
        let connected: Vec<(SocketAddr, u8)> = self
            .peers
            .iter()
            .filter(|(k, _)| **k != key)
            .filter_map(|(_, p)| {
                let mut flags = 0;
                if p.encrypted {
                    flags |= PEX_FLAG_ENCRYPTION;
                }
                if p.transport == Transport::Utp {
                    flags |= PEX_FLAG_UTP;
                }
                if p.bitfield.as_ref().is_some_and(Bitfield::is_complete) {
                    flags |= PEX_FLAG_SEED;
                }
                p.listen_addr.map(|a| (a, flags))
            })
            .collect();
        let Some(p) = self.peers.get_mut(&key) else {
            return;
        };
        let Some(id) = p.ext.as_ref().and_then(|e| e.id_for(UT_PEX)) else {
            return;
        };
        if !first
            && p.pex_last_ms
                .is_some_and(|t| now.saturating_sub(t) < PEX_INTERVAL_MS)
        {
            return;
        }
        if first && p.pex_last_ms.is_some() {
            return;
        }
        let now_set: HashSet<SocketAddr> = connected.iter().map(|(a, _)| *a).collect();
        let mut pex = Pex::default();
        for (a, f) in &connected {
            if !p.pex_sent.contains(a) && pex.added.len() < ext::PEX_MAX_ADDED {
                pex.added.push(*a);
                pex.added_flags.push(*f);
            }
        }
        for a in &p.pex_sent {
            if !now_set.contains(a) && pex.dropped.len() < ext::PEX_MAX_DROPPED {
                pex.dropped.push(*a);
            }
        }
        p.pex_last_ms = Some(now);
        if pex.is_empty() {
            return;
        }
        for a in &pex.added {
            p.pex_sent.insert(*a);
        }
        for a in &pex.dropped {
            p.pex_sent.remove(a);
        }
        let _ = p.tx.try_send(PeerCmd::Extended {
            id,
            payload: pex.encode(),
        });
    }

    // File priorities

    async fn set_priorities(&mut self, files: Vec<(usize, FilePriority)>) -> Result<(), String> {
        if let Some((_, prios)) = self.deferred.as_mut() {
            for (i, p) in files {
                *prios
                    .get_mut(i)
                    .ok_or_else(|| format!("no file with index {i}"))? = p;
            }
            self.resume_dirty = true;
            self.save_resume().await;
            return Ok(());
        }
        let Some(r) = self.ready.as_mut() else {
            return Err("the torrent's metadata is not known yet".into());
        };
        let mut prios = r.priorities.clone();
        for (i, p) in files {
            let slot = prios
                .get_mut(i)
                .ok_or_else(|| format!("no file with index {i}"))?;
            *slot = p;
        }
        let was_complete = r.picker.is_complete();
        let storage = Arc::clone(&r.storage);
        let pr = prios.clone();
        tokio::task::spawn_blocking(move || storage.set_priorities(&pr))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("changing file priorities: {e}"))?;
        r.priorities = prios;
        let cancels = apply_priorities(r);
        let skipped: Vec<u32> = self
            .buffers
            .keys()
            .copied()
            .filter(|i| r.picker.priority(*i) == PiecePriority::Skip)
            .collect();
        for i in skipped {
            self.drop_buffer(i);
        }
        self.send_cancels(cancels);
        self.resume_dirty = true;
        let complete = self.is_complete();
        self.update_interest_all(false);
        if complete && !was_complete {
            self.on_complete(true);
        }
        self.save_resume().await;
        Ok(())
    }

    // Internal results

    async fn on_internal(&mut self, msg: Internal) {
        match msg {
            Internal::Checked(res) => self.on_checked(res),
            Internal::Hashed {
                index,
                ok,
                write,
                data,
            } => self.on_hashed(index, ok, write, data),
            Internal::Dialed { addr, result, slot } => self.on_dialed(addr, result, slot),
            Internal::Tracker { round, url, result } => {
                if round == self.announce_round {
                    self.on_tracker(url, result);
                }
            }
            Internal::AnnounceDone { round, event } => {
                if round != self.announce_round {
                    return;
                }
                self.announcing = false;
                if self.announce_ok && event == Event::Completed {
                    self.completed_pending = false;
                }
                if !self.announce_ok && event == Event::Started {
                    self.started_sent = false;
                }
                let wait = if self.announce_ok {
                    self.min_interval_ms
                } else {
                    ANNOUNCE_RETRY_MS
                };
                // Completion that happened during this round is told at once.
                let now = self.now();
                self.next_announce_ms = if self.completed_pending && event != Event::Completed {
                    now
                } else {
                    now + wait
                };
            }
            Internal::DhtPeers(addrs) => {
                for a in addrs {
                    self.learn_swarm(a, false);
                }
                self.connect_more();
            }
            Internal::DhtDone => {
                self.dht_task = None;
                self.dht_running = false;
                self.next_dht_ms = self.now() + DHT_INTERVAL_MS;
            }
        }
    }

    fn on_tracker(&mut self, url: String, result: Result<AnnounceResponse, String>) {
        let Some(t) = self.trackers.iter_mut().find(|t| t.url == url) else {
            return;
        };
        match result {
            Ok(resp) => {
                t.status = "ok".into();
                t.message = resp.warning.clone();
                t.seeders = resp.seeders;
                t.leechers = resp.leechers;
                t.peers = u32::try_from(resp.peers.len()).unwrap_or(u32::MAX);
                self.announce_ok = true;
                let interval =
                    u64::from(resp.interval_secs.max(resp.min_interval_secs.unwrap_or(0))) * 1000;
                self.min_interval_ms = interval.clamp(ANNOUNCE_MIN_MS, ANNOUNCE_MAX_MS);
                for a in resp.peers.into_iter().take(PEERS_PER_SOURCE) {
                    self.learn_swarm(a, false);
                }
                self.connect_more();
            }
            Err(e) => {
                t.status = "error".into();
                t.message = Some(e);
            }
        }
    }

    // Trackers and DHT

    fn rebuild_trackers(&mut self) {
        let (strict, proxy) = self.shared.privacy_flags();
        let ordered = tracker::order_tiers(&self.tiers, strict, !proxy);
        let mut next = Vec::new();
        for (n, tier) in ordered.iter().enumerate() {
            for url in tier {
                let old = self.trackers.iter().find(|t| &t.url == url);
                next.push(TrackerState {
                    url: url.clone(),
                    tier: u32::try_from(n).unwrap_or(u32::MAX),
                    status: old.map_or_else(|| "not contacted".into(), |t| t.status.clone()),
                    message: old.and_then(|t| t.message.clone()),
                    seeders: old.and_then(|t| t.seeders),
                    leechers: old.and_then(|t| t.leechers),
                    peers: old.map_or(0, |t| t.peers),
                });
            }
        }
        self.trackers = next;
        // Trackers left out, listed with the reason so status explains them.
        let mut skipped = Vec::new();
        for (n, tier) in self.tiers.iter().enumerate() {
            for url in tier {
                let url = url.trim();
                if self.trackers.iter().any(|t| t.url == url)
                    || skipped
                        .iter()
                        .any(|(u, _, _): &(String, u32, &str)| u == url)
                {
                    continue;
                }
                let why = skip_reason(tracker::tracker_kind(url), strict, proxy);
                skipped.push((url.to_string(), u32::try_from(n).unwrap_or(u32::MAX), why));
            }
        }
        self.skipped_trackers = skipped;
    }

    fn announce_request(&self, event: Event) -> AnnounceRequest {
        let left = match &self.ready {
            Some(r) => r.picker.wanted_remaining_bytes(),
            None => u64::from(BLOCK_SIZE),
        };
        AnnounceRequest {
            info_hash: self.ih,
            peer_id: self.shared.peer_id,
            port: self.shared.listen_port,
            uploaded: self.uploaded_now(),
            downloaded: self.downloaded,
            left,
            event,
            numwant: NUMWANT,
            key: self.shared.tracker_key,
        }
    }

    fn tiers_now(&self) -> Vec<Vec<String>> {
        let mut tiers: Vec<Vec<String>> = Vec::new();
        for t in &self.trackers {
            let i = t.tier as usize;
            while tiers.len() <= i {
                tiers.push(Vec::new());
            }
            if let Some(tier) = tiers.get_mut(i) {
                tier.push(t.url.clone());
            }
        }
        tiers
    }

    fn announce(&mut self) {
        if self.trackers.is_empty() || self.announcing {
            return;
        }
        let event = if !self.started_sent {
            Event::Started
        } else if self.completed_pending {
            Event::Completed
        } else {
            Event::None
        };
        // `completed` stays pending until a round carrying it succeeds.
        self.started_sent = true;
        self.announcing = true;
        self.announce_ok = false;
        self.announce_round += 1;
        let round = self.announce_round;
        let req = self.announce_request(event);
        let tiers = self.tiers_now();
        let client = self.shared.tracker();
        let tx = self.internal_tx.clone();
        tokio::spawn(async move {
            for tier in tiers {
                for url in tier {
                    let result = client.announce(&url, &req).await.map_err(|e| e.to_string());
                    let ok = result.is_ok();
                    let _ = tx.send(Internal::Tracker { round, url, result });
                    if ok {
                        break;
                    }
                }
            }
            let _ = tx.send(Internal::AnnounceDone { round, event });
        });
    }

    /// Announces `stopped` to the trackers that answered before, in the
    /// background, bounded by a short timeout. Await the handle to wait.
    fn announce_stopped(&mut self) -> Option<tokio::task::JoinHandle<()>> {
        let urls: Vec<String> = self
            .trackers
            .iter()
            .filter(|t| t.status == "ok")
            .map(|t| t.url.clone())
            .collect();
        if urls.is_empty() {
            return None;
        }
        let req = self.announce_request(Event::Stopped);
        let client = self.shared.tracker();
        Some(tokio::spawn(async move {
            let mut set = tokio::task::JoinSet::new();
            for url in urls {
                let (client, req) = (Arc::clone(&client), req.clone());
                set.spawn(async move { client.announce(&url, &req).await });
            }
            let _ = tokio::time::timeout(STOPPED_TIMEOUT, async {
                while set.join_next().await.is_some() {}
            })
            .await;
        }))
    }

    fn dht_lookup(&mut self) {
        if self.private || self.dht_running {
            return;
        }
        let Some(dht) = self.shared.dht() else {
            return;
        };
        self.dht_running = true;
        let ih = self.ih;
        let port = self.shared.listen_port;
        let tx = self.internal_tx.clone();
        self.dht_task = Some(tokio::spawn(async move {
            let mut rx = dht.get_peers(ih).await;
            let mut batch = Vec::new();
            let mut taken = 0usize;
            loop {
                match tokio::time::timeout(Duration::from_secs(1), rx.recv()).await {
                    Ok(Some(_)) if taken >= PEERS_PER_SOURCE => {}
                    Ok(Some(a)) => {
                        taken += 1;
                        batch.push(a);
                        if batch.len() >= 32 {
                            let _ = tx.send(Internal::DhtPeers(std::mem::take(&mut batch)));
                        }
                    }
                    Ok(None) => break,
                    Err(_) => {
                        if !batch.is_empty() {
                            let _ = tx.send(Internal::DhtPeers(std::mem::take(&mut batch)));
                        }
                    }
                }
            }
            if !batch.is_empty() {
                let _ = tx.send(Internal::DhtPeers(batch));
            }
            dht.announce(ih, port).await;
            let _ = tx.send(Internal::DhtDone);
        }));
    }

    // Timers

    async fn on_tick(&mut self) {
        let now = self.now();
        if !self.active() {
            self.save_resume_if_due(now).await;
            return;
        }
        // Request timeouts, then buffers nobody fills any more.
        if let Some(r) = self.ready.as_mut() {
            let late = r.picker.timed_out(now);
            self.send_cancels(late);
            self.expire_buffers(now);
        }
        self.flush_haves();
        // Metadata request timeouts.
        if self.ready.is_none() {
            for p in self.peers.values_mut() {
                if p.meta_request
                    .is_some_and(|(_, t)| now.saturating_sub(t) > METADATA_TIMEOUT_MS)
                {
                    p.meta_request = None;
                    p.meta_retry_ms = now + METADATA_RETRY_MS;
                }
            }
            self.request_metadata();
        }
        // Top up pipelines.
        let keys: Vec<PeerKey> = self.peers.keys().copied().collect();
        for k in &keys {
            self.fill(*k);
        }
        // Choking.
        let due = now.saturating_sub(self.last_choke_ms) >= tick_ms(limits::CHOKE_INTERVAL);
        let soon = self.rechoke && now.saturating_sub(self.last_choke_ms) >= 1000;
        if due || soon {
            self.run_choker(now);
        }
        // PEX.
        for k in &keys {
            self.send_pex(*k, false);
        }
        // New connections, once a second.
        if now.saturating_sub(self.last_connect_ms) >= 1000 {
            self.last_connect_ms = now;
            self.connect_more();
        }
        if !self.checking && now >= self.next_announce_ms {
            self.announce();
        }
        if !self.checking && now >= self.next_dht_ms {
            self.dht_lookup();
        }
        self.check_ratio();
        self.save_resume_if_due(now).await;
    }

    fn run_choker(&mut self, now: u64) {
        self.last_choke_ms = now;
        self.rechoke = false;
        let seeding = self.is_complete();
        let list: Vec<ChokePeer> = self
            .peers
            .iter()
            .map(|(k, p)| {
                let (down, up) = p.stats.rates(now);
                ChokePeer {
                    key: *k,
                    interested: p.peer_interested,
                    download_rate: down,
                    upload_rate: up,
                    snubbed: !p.peer_choking
                        && p.inflight > 0
                        && now.saturating_sub(p.last_block_ms) > SNUB_MS,
                }
            })
            .collect();
        let random = self.random();
        let unchoke: HashSet<PeerKey> = self
            .choker
            .tick(now, &list, seeding, random)
            .into_iter()
            .collect();
        for (k, p) in &mut self.peers {
            let want_unchoked = unchoke.contains(k);
            if want_unchoked && p.am_choking {
                p.am_choking = false;
                let _ = p.tx.try_send(PeerCmd::Unchoke);
            } else if !want_unchoked && !p.am_choking {
                p.am_choking = true;
                let _ = p.tx.try_send(PeerCmd::Choke);
            }
        }
    }

    fn check_ratio(&mut self) {
        let Some(ratio) = self.shared.settings().seed_ratio else {
            return;
        };
        let Some(r) = self.ready.as_ref() else {
            return;
        };
        if !r.picker.is_complete() || self.stopped_by_ratio || self.paused {
            return;
        }
        let size = r.meta.info.total_length.max(1);
        if self.uploaded_now() as f64 / size as f64 >= ratio {
            self.stopped_by_ratio = true;
            self.stop_activity();
        }
    }

    fn uploaded_now(&self) -> u64 {
        self.uploaded_base
            + self.uploaded_closed
            + self.peers.values().map(|p| p.stats.totals().1).sum::<u64>()
    }

    /// Resume data for the current counters, flags and save path.
    fn resume_data(
        &self,
        bitfield: Vec<u8>,
        piece_count: u32,
        files: Vec<(u64, i64)>,
        file_priorities: Vec<FilePriority>,
    ) -> ResumeData {
        ResumeData {
            info_hash: self.ih,
            bitfield,
            piece_count,
            files,
            uploaded: self.uploaded_now(),
            downloaded: self.downloaded_base + self.downloaded,
            paused: self.paused,
            subdir: self.subdir.clone(),
            file_priorities,
            save_path: Some(self.save_path.to_string_lossy().into_owned()),
            owned_files: self
                .ready
                .as_ref()
                .and_then(|r| r.storage.owned_files().ok())
                .unwrap_or_default(),
        }
    }

    async fn save_resume_if_due(&mut self, now: u64) {
        if self.resume_dirty
            && now.saturating_sub(self.last_resume_ms) >= tick_ms(limits::RESUME_SAVE_INTERVAL)
        {
            self.save_resume().await;
        }
    }

    async fn save_resume(&mut self) {
        self.last_resume_ms = self.now();
        if !self.resume_dirty {
            return;
        }
        self.resume_dirty = false;
        if let Some((meta, prios)) = &self.deferred {
            let count = meta.info.piece_count();
            let data = self.resume_data(
                Bitfield::new(count).as_bytes().to_vec(),
                count,
                Vec::new(),
                prios.clone(),
            );
            if let Err(e) = resume::save_resume(&self.shared.data_dir, &data).await {
                eprintln!("waypoint: saving resume data for {}: {e}", self.ih);
            }
            return;
        }
        let Some(r) = self.ready.as_ref() else {
            return;
        };
        if self.checking {
            // The bitfield is not settled; save once the check is done.
            self.resume_dirty = true;
            return;
        }
        let storage = Arc::clone(&r.storage);
        let files = tokio::task::spawn_blocking(move || storage.file_stats())
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default();
        let (bitfield, count, prios) = (
            r.picker.have().as_bytes().to_vec(),
            r.meta.info.piece_count(),
            r.priorities.clone(),
        );
        let data = self.resume_data(bitfield, count, files, prios);
        if let Err(e) = resume::save_resume(&self.shared.data_dir, &data).await {
            eprintln!("waypoint: saving resume data for {}: {e}", self.ih);
            self.resume_dirty = true;
        }
        self.resume = Some(data);
    }

    // Status

    fn no_peers_reason(&self) -> Option<String> {
        if !self.peers.is_empty() || !self.active() {
            return None;
        }
        if self.is_complete() && self.shared.net_error.is_none() {
            // Seeding with nobody to serve is normal. The one thing worth
            // saying: nobody has ever reached us, which hints at the port.
            if self.shared.incoming_seen.load(Ordering::Relaxed) || self.shared.listen_port == 0 {
                return None;
            }
            return Some(format!(
                "no incoming connections yet: port {} may not be reachable from the internet                  (waypoint does not open ports with UPnP)",
                self.shared.listen_port
            ));
        }
        let (strict, proxy) = self.shared.privacy_flags();
        let all: Vec<&String> = self.tiers.iter().flatten().collect();
        let mut reasons = Vec::new();
        if let Some(e) = &self.shared.net_error {
            reasons.push(e.clone());
        }
        if strict {
            let skipped = all
                .iter()
                .filter(|u| tracker::tracker_kind(u) != Some(TrackerKind::Https))
                .count();
            if skipped > 0 {
                reasons.push(format!(
                    "{skipped} tracker{} skipped by strict mode",
                    if skipped == 1 { "" } else { "s" }
                ));
            }
        } else if proxy {
            let udp = all
                .iter()
                .filter(|u| tracker::tracker_kind(u) == Some(TrackerKind::Udp))
                .count();
            if udp > 0 {
                reasons.push(format!(
                    "{udp} UDP tracker{} disabled by proxy",
                    if udp == 1 { "" } else { "s" }
                ));
            }
        }
        let dht_on = self.shared.dht().is_some() && !self.private;
        if self.trackers.is_empty() && !dht_on && self.book.is_empty() {
            reasons.push(if self.private {
                "no usable trackers and DHT is off for private torrents".into()
            } else {
                "no usable trackers and DHT is off".into()
            });
        }
        if !self.hs_failures.is_empty() {
            let parts: Vec<String> = self
                .hs_failures
                .iter()
                .map(|(c, n)| format!("{n} {c}"))
                .collect();
            reasons.push(format!("connections failed: {}", parts.join(", ")));
        }
        if reasons.is_empty() {
            reasons.push(if self.book.is_empty() {
                "looking for peers".into()
            } else {
                format!("{} known peers, none connected yet", self.book.len())
            });
        }
        Some(reasons.join("; "))
    }

    fn publish(&mut self) {
        let now = self.now();
        let mut down_rate = 0;
        let mut up_rate = 0;
        let peers: Vec<PeerStatus> = self
            .peers
            .values()
            .map(|p| {
                let (d, u) = p.stats.rates(now);
                down_rate += d;
                up_rate += u;
                PeerStatus {
                    addr: p.addr,
                    client: p.client.clone(),
                    encrypted: p.encrypted,
                    utp: p.transport == Transport::Utp,
                    have: p.bitfield.as_ref().map_or(0, Bitfield::count),
                    down_rate: d,
                    up_rate: u,
                    am_choking: p.am_choking,
                    am_interested: p.am_interested,
                    peer_choking: p.peer_choking,
                    peer_interested: p.peer_interested,
                    incoming: p.incoming,
                }
            })
            .collect();
        let (
            size,
            piece_length,
            piece_count,
            pieces_have,
            have_bytes,
            files,
            wanted_pieces,
            wanted_have,
            wanted_left,
        ) = match &self.ready {
            Some(r) => {
                let info = &r.meta.info;
                let files = info
                    .files
                    .iter()
                    .enumerate()
                    .map(|(i, f)| FileStatus {
                        path: f.path.clone(),
                        size: f.length,
                        have: r.file_have.get(i).copied().unwrap_or(0),
                        priority: storage::file_priority(&r.priorities, i),
                    })
                    .collect();
                let have = r.picker.have();
                let have_bytes = have
                    .iter_set()
                    .map(|i| u64::from(info.piece_size(i).unwrap_or(0)))
                    .sum();
                (
                    info.total_length,
                    info.piece_length,
                    info.piece_count(),
                    have.count(),
                    have_bytes,
                    files,
                    r.picker.wanted_count(),
                    r.picker.wanted_have_count(),
                    r.picker.wanted_remaining_bytes(),
                )
            }
            None => match &self.deferred {
                Some((meta, prios)) => {
                    let info = &meta.info;
                    let files = info
                        .files
                        .iter()
                        .enumerate()
                        .map(|(i, f)| FileStatus {
                            path: f.path.clone(),
                            size: f.length,
                            have: 0,
                            priority: storage::file_priority(prios, i),
                        })
                        .collect();
                    let wanted = info.piece_count();
                    (
                        info.total_length,
                        info.piece_length,
                        wanted,
                        0,
                        0,
                        files,
                        wanted,
                        0,
                        info.total_length,
                    )
                }
                None => (0, 0, 0, 0, 0, Vec::new(), 0, 0, 0),
            },
        };
        let mut trackers: Vec<TrackerStatus> = self
            .trackers
            .iter()
            .map(|t| TrackerStatus {
                url: t.url.clone(),
                tier: t.tier,
                status: t.status.clone(),
                message: t.message.clone(),
                seeders: t.seeders,
                leechers: t.leechers,
                peers: t.peers,
                next_announce_ms: (!self.announcing && self.active())
                    .then(|| self.next_announce_ms.saturating_sub(now)),
            })
            .collect();
        trackers.extend(
            self.skipped_trackers
                .iter()
                .map(|(url, tier, why)| TrackerStatus {
                    url: url.clone(),
                    tier: *tier,
                    status: "skipped".into(),
                    message: Some((*why).to_string()),
                    seeders: None,
                    leechers: None,
                    peers: 0,
                    next_announce_ms: None,
                }),
        );
        let status = TorrentStatus {
            info_hash: self.ih,
            name: self.name.clone(),
            state: self.state(),
            size,
            have_bytes,
            wanted_pieces,
            wanted_have,
            wanted_left,
            downloaded: self.downloaded_base + self.downloaded,
            uploaded: self.uploaded_now(),
            session_down: self.downloaded,
            session_up: self.uploaded_now().saturating_sub(self.uploaded_base),
            down_rate,
            up_rate,
            save_path: self.save_path.clone(),
            piece_length,
            piece_count,
            pieces_have,
            private: self.private,
            comment: self.comment.clone(),
            error: self.error.clone(),
            no_peers_reason: self.no_peers_reason(),
            peers,
            files,
            trackers,
        };
        self.status_tx.send_replace(Arc::new(status));
    }
}

/// A fresh picker for `have`, with the piece priorities from the file
/// priorities. Peers must be registered again by the caller.
fn rebuild_picker(r: &mut Ready, have: &Bitfield) {
    let info = &r.meta.info;
    r.picker = Picker::new(
        info.piece_count(),
        info.piece_length,
        info.total_length,
        have,
    );
    apply_priorities(r);
}

/// Builds the picker's piece priorities from the file priorities and returns
/// the requests to cancel. Also recomputes the wanted byte total.
fn apply_priorities(r: &mut Ready) -> Vec<(PeerKey, BlockRef)> {
    let layout = r.storage.layout();
    let per_piece: Vec<PiecePriority> = storage::piece_priorities(layout, &r.priorities)
        .into_iter()
        .map(prio_of)
        .collect();
    r.wanted_bytes = per_piece
        .iter()
        .enumerate()
        .filter(|(_, p)| p.is_wanted())
        .map(|(i, _)| u64::from(layout.piece_size(i as u32)))
        .sum();
    r.picker.set_priorities(&per_piece)
}

/// Whether an address from the swarm is worth a connection: no loopback,
/// link local, multicast or broadcast address, unless `bind` (our own bind
/// address) is on that kind of network too (tests run on loopback).
fn swarm_addr_ok(addr: &SocketAddr, bind: Option<IpAddr>) -> bool {
    fn link_local(ip: &IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => v4.is_link_local(),
            IpAddr::V6(v6) => v6.segments().first().is_some_and(|s| s & 0xffc0 == 0xfe80),
        }
    }
    let same_kind = |f: fn(&IpAddr) -> bool| bind.is_some_and(|b| f(&b));
    let ip = addr.ip();
    if ip.is_multicast() || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast()) {
        return false;
    }
    if ip.is_loopback() {
        return same_kind(IpAddr::is_loopback);
    }
    if link_local(&ip) {
        return same_kind(link_local);
    }
    true
}

/// Why a tracker of the torrent is not used.
fn skip_reason(kind: Option<TrackerKind>, strict: bool, proxy: bool) -> &'static str {
    match kind {
        None => "skipped: not an http, https or udp tracker URL",
        Some(TrackerKind::Https) => "skipped: listed twice",
        Some(_) if strict => "skipped: strict privacy allows HTTPS trackers only",
        Some(TrackerKind::Udp) if proxy => {
            "skipped: UDP trackers are disabled while a proxy is set"
        }
        Some(_) => "skipped: listed twice",
    }
}

fn backoff(failures: u32) -> u64 {
    let base: u64 = 15_000;
    base.saturating_mul(1u64 << failures.min(6))
        .min(30 * 60_000)
}

/// A client name from an Azureus style peer id (`-XX1234-`), raw text.
fn client_from_id(id: &PeerId) -> Option<String> {
    let b = id.as_bytes();
    if b.first() == Some(&b'-') && b.get(7) == Some(&b'-') {
        let code = b.get(1..3)?;
        let ver = b.get(3..7)?;
        if code.iter().chain(ver).all(u8::is_ascii_alphanumeric) {
            return Some(format!(
                "{} {}",
                String::from_utf8_lossy(code),
                String::from_utf8_lossy(ver)
            ));
        }
    }
    None
}

fn placeholder(ih: InfoHash) -> TorrentStatus {
    TorrentStatus {
        info_hash: ih,
        name: String::new(),
        state: TorrentState::FetchingMetadata,
        size: 0,
        have_bytes: 0,
        wanted_pieces: 0,
        wanted_have: 0,
        wanted_left: 0,
        downloaded: 0,
        uploaded: 0,
        session_down: 0,
        session_up: 0,
        down_rate: 0,
        up_rate: 0,
        save_path: PathBuf::new(),
        piece_length: 0,
        piece_count: 0,
        pieces_have: 0,
        private: false,
        comment: None,
        error: None,
        no_peers_reason: None,
        peers: Vec::new(),
        files: Vec::new(),
        trackers: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swarm_addresses_are_filtered() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let lo: Option<IpAddr> = Some("127.0.0.1".parse().unwrap());
        assert!(swarm_addr_ok(&a("203.0.113.5:6881"), None));
        assert!(
            swarm_addr_ok(&a("192.168.1.9:6881"), None),
            "LAN peers are fine"
        );
        assert!(!swarm_addr_ok(&a("127.0.0.1:6881"), None));
        assert!(!swarm_addr_ok(&a("[::1]:6881"), None));
        assert!(swarm_addr_ok(&a("127.0.0.1:6881"), lo));
        assert!(!swarm_addr_ok(&a("169.254.3.4:6881"), None));
        assert!(!swarm_addr_ok(&a("[fe80::1]:6881"), None));
        assert!(swarm_addr_ok(
            &a("169.254.3.4:6881"),
            Some("169.254.9.9".parse().unwrap())
        ));
        assert!(!swarm_addr_ok(&a("224.0.0.1:6881"), None));
        assert!(!swarm_addr_ok(&a("255.255.255.255:6881"), None));
    }

    #[test]
    fn backoff_grows_and_is_capped() {
        assert!(backoff(1) < backoff(2));
        assert_eq!(backoff(40), backoff(6));
        assert!(backoff(40) <= 30 * 60_000);
    }
}
