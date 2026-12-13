//! Edge: the session task. Owns all torrent state and publishes snapshots.
//!
//! # Public API (the contract `app`, the daemon and tests build on)
//!
//! - [`Engine::start`] spawns the session task on the current tokio runtime and
//!   returns an [`EngineHandle`].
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
//! The session below is an in memory stub: it lists added torrents, flips
//! pause and resume, removes, and applies settings (saving `config.json` when
//! `EngineConfig::config_file` is set). It moves no data. The download engine
//! replaces the internals of `Session` and keeps everything public here.

pub mod listener;
pub mod resume;
pub mod torrent;

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::io::AsyncReadExt;
use tokio::sync::{mpsc, oneshot, watch};

use crate::app::model::{
    FileInfo, LoadedSource, SessionStats, SettingChange, Settings, Snapshot, SwarmText,
    TorrentDetail, TorrentId, TorrentState, TorrentSummary, TorrentView, TrackerInfo, join_path,
};
use crate::id::hex_encode;
use crate::limits::TORRENT_FILE_MAX;
pub use crate::storage::FilePriority;

/// Capacity of the command channel. Senders wait when it is full.
pub const COMMAND_QUEUE: usize = 64;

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
    /// runtime. Fails if the data directory cannot be created.
    pub async fn start(cfg: EngineConfig) -> io::Result<EngineHandle> {
        tokio::fs::create_dir_all(&cfg.data_dir).await?;
        let (tx, rx) = mpsc::channel(COMMAND_QUEUE);
        let mut session = Session::new(cfg);
        let (snap_tx, snap_rx) = watch::channel(Arc::new(session.build_snapshot()));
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

/// Writes `bytes` to `path` through a temp file and a rename.
pub async fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        tokio::fs::create_dir_all(dir).await?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    tokio::fs::write(&tmp, bytes).await?;
    tokio::fs::rename(&tmp, path).await
}

// The stub session

const STUB_NO_PEERS: &str = "the download engine is not built yet, this daemon only lists torrents";

struct StubTorrent {
    view: TorrentView,
    has_metadata: bool,
}

struct Session {
    cfg: EngineConfig,
    torrents: Vec<StubTorrent>,
    generation: u64,
}

impl Session {
    fn new(cfg: EngineConfig) -> Self {
        Self {
            cfg,
            torrents: Vec::new(),
            generation: 0,
        }
    }

    async fn run(
        &mut self,
        mut rx: mpsc::Receiver<Envelope>,
        snap_tx: watch::Sender<Arc<Snapshot>>,
    ) {
        while let Some((cmd, reply)) = rx.recv().await {
            let shutdown = matches!(cmd, EngineCommand::Shutdown);
            let result = self.apply(cmd).await;
            if result.is_ok() {
                self.generation += 1;
                snap_tx.send_replace(Arc::new(self.build_snapshot()));
            }
            let _ = reply.send(result);
            if shutdown {
                break;
            }
        }
    }

    async fn apply(&mut self, cmd: EngineCommand) -> Result<(), EngineError> {
        match cmd {
            EngineCommand::Add {
                source,
                subdir,
                paused,
            } => {
                let id = source.id();
                if self.find(id).is_some() {
                    return Err(EngineError::AlreadyExists(id));
                }
                let mut save_path = self.cfg.settings.download_root.clone();
                if let Some(sub) = subdir {
                    save_path.push(sub);
                }
                self.torrents.push(stub_torrent(&source, save_path, paused));
            }
            EngineCommand::Pause(sel) => self.set_paused(sel, true)?,
            EngineCommand::Resume(sel) => self.set_paused(sel, false)?,
            EngineCommand::Remove { id, delete_data: _ } => {
                let i = self.find(id).ok_or(EngineError::NotFound(id))?;
                self.torrents.remove(i);
            }
            EngineCommand::Recheck(id) | EngineCommand::SetFilePriorities { id, .. } => {
                self.find(id).ok_or(EngineError::NotFound(id))?;
            }
            EngineCommand::ChangeSettings(changes) => {
                for c in &changes {
                    self.cfg.settings.apply(c);
                }
                self.save_settings().await?;
            }
            EngineCommand::Shutdown => {}
        }
        Ok(())
    }

    fn find(&self, id: TorrentId) -> Option<usize> {
        self.torrents.iter().position(|t| t.view.id() == id)
    }

    fn set_paused(&mut self, sel: Selection, paused: bool) -> Result<(), EngineError> {
        if let Selection::One(id) = sel {
            self.find(id).ok_or(EngineError::NotFound(id))?;
        }
        for t in &mut self.torrents {
            if sel == Selection::All || sel == Selection::One(t.view.id()) {
                t.view.detail.summary.state = running_state(paused, t.has_metadata);
            }
        }
        Ok(())
    }

    async fn save_settings(&self) -> Result<(), EngineError> {
        let Some(path) = &self.cfg.config_file else {
            return Ok(());
        };
        let json = serde_json::to_vec_pretty(&self.cfg.settings)
            .map_err(|e| EngineError::Failed(format!("encoding settings: {e}")))?;
        write_atomic(path, &json)
            .await
            .map_err(|e| EngineError::Failed(format!("saving {}: {e}", path.display())))
    }

    fn build_snapshot(&self) -> Snapshot {
        let active = self
            .torrents
            .iter()
            .filter(|t| t.view.detail.summary.state != TorrentState::Paused)
            .count();
        Snapshot {
            generation: self.generation,
            settings: self.cfg.settings.clone(),
            torrents: self.torrents.iter().map(|t| t.view.clone()).collect(),
            stats: SessionStats {
                torrents: u32::try_from(self.torrents.len()).unwrap_or(u32::MAX),
                active: u32::try_from(active).unwrap_or(u32::MAX),
                dht_nodes: None,
                ..SessionStats::default()
            },
        }
    }
}

fn running_state(paused: bool, has_metadata: bool) -> TorrentState {
    match (paused, has_metadata) {
        (true, _) => TorrentState::Paused,
        (false, true) => TorrentState::Downloading,
        (false, false) => TorrentState::FetchingMetadata,
    }
}

fn stub_torrent(source: &LoadedSource, save_path: PathBuf, paused: bool) -> StubTorrent {
    let id = source.id();
    let (name, size, piece_length, piece_count, private, comment, files, tiers) = match source {
        LoadedSource::Torrent { meta, .. } => {
            let files = meta
                .info
                .files
                .iter()
                .zip(0u32..)
                .map(|(f, index)| FileInfo {
                    index,
                    path_from_torrent: join_path(&f.path),
                    size: f.length,
                    have: 0,
                    progress: 0.0,
                    priority: FilePriority::Normal,
                })
                .collect();
            (
                SwarmText::new(&meta.info.name),
                meta.info.total_length,
                meta.info.piece_length,
                meta.info.piece_count(),
                meta.info.private,
                meta.comment.as_deref().map(SwarmText::new),
                files,
                meta.announce_tiers.clone(),
            )
        }
        LoadedSource::Magnet(m) => (
            SwarmText::new(m.name.as_deref().unwrap_or(&id.to_hex())),
            0,
            0,
            0,
            false,
            None,
            Vec::new(),
            vec![m.trackers.clone()],
        ),
    };
    let has_metadata = matches!(source, LoadedSource::Torrent { .. });
    let trackers = tiers
        .iter()
        .zip(0u32..)
        .flat_map(|(tier, n)| {
            tier.iter().map(move |url| TrackerInfo {
                url: SwarmText::new(url),
                tier: n,
                status: "not contacted".into(),
                message_from_tracker: None,
                seeders: None,
                leechers: None,
                peers: 0,
                next_announce_secs: None,
            })
        })
        .collect();
    StubTorrent {
        has_metadata,
        view: TorrentView {
            detail: TorrentDetail {
                summary: TorrentSummary {
                    id,
                    name_from_torrent: name,
                    state: running_state(paused, has_metadata),
                    progress: 0.0,
                    size,
                    have: 0,
                    downloaded: 0,
                    uploaded: 0,
                    down_rate: 0,
                    up_rate: 0,
                    peers: 0,
                    eta_secs: None,
                },
                save_path,
                piece_length,
                piece_count,
                pieces_have: 0,
                private,
                comment_from_torrent: comment,
                error: None,
                no_peers_reason: Some(STUB_NO_PEERS.into()),
            },
            peers: Vec::new(),
            files,
            trackers,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            settings: Settings::default(),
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
