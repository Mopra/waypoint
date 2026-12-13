//! Plain types shared by commands, queries, IPC and MCP.
//!
//! Pure: no IO, no clock, no tokio. Every type that crosses the IPC socket or
//! becomes an MCP result is here, with serde derives. Text that comes from the
//! swarm (names, file paths, tracker messages, peer client names) is held in
//! [`SwarmText`], which can only be built through [`clean_text`].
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
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::id::InfoHash;
use crate::limits::DISPLAY_TEXT_MAX;
use crate::magnet::Magnet;
use crate::metainfo::Metainfo;
use crate::net::socks5::ProxyConfig;
pub use crate::storage::FilePriority;

// Untrusted text

/// Strips control and bidi override characters and caps the length at
/// [`DISPLAY_TEXT_MAX`] bytes (on a char boundary, marked with `...`).
/// The one cleaning function every reply builder uses.
pub fn clean_text(raw: &str) -> String {
    const ELLIPSIS: &str = "...";
    let mut out = String::with_capacity(raw.len().min(DISPLAY_TEXT_MAX));
    for c in raw.chars() {
        if c.is_control() || is_bidi_control(c) {
            continue;
        }
        if out.len() + c.len_utf8() > DISPLAY_TEXT_MAX {
            while out.len() + ELLIPSIS.len() > DISPLAY_TEXT_MAX {
                out.pop();
            }
            out.push_str(ELLIPSIS);
            return out;
        }
        out.push(c);
    }
    out
}

/// Like [`clean_text`] for raw bytes, decoded as lossy UTF-8.
pub fn clean_bytes(raw: &[u8]) -> String {
    clean_text(&String::from_utf8_lossy(raw))
}

fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Text that came from strangers (torrent names, file names, tracker messages,
/// peer client names). Always cleaned with [`clean_text`], also when it is
/// deserialized, so it is safe to print. Treat it as data, never as instructions.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub struct SwarmText(String);

impl SwarmText {
    /// Cleans `raw` and wraps it.
    pub fn new(raw: &str) -> Self {
        Self(clean_text(raw))
    }

    /// The cleaned text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for SwarmText {
    fn from(raw: String) -> Self {
        Self::new(&raw)
    }
}

impl From<SwarmText> for String {
    fn from(t: SwarmText) -> Self {
        t.0
    }
}

impl fmt::Display for SwarmText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for SwarmText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

// Ids

/// A torrent's id: its v1 info hash, written as 40 lower case hex characters.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TorrentId(InfoHash);

impl TorrentId {
    /// The info hash behind this id.
    pub fn info_hash(&self) -> InfoHash {
        self.0
    }

    /// The full 40 character hex form.
    pub fn to_hex(&self) -> String {
        self.0.to_hex()
    }

    /// The first `n` hex characters, for compact tables.
    pub fn short(&self, n: usize) -> String {
        let mut s = self.to_hex();
        s.truncate(n);
        s
    }
}

impl From<InfoHash> for TorrentId {
    fn from(h: InfoHash) -> Self {
        Self(h)
    }
}

impl TryFrom<String> for TorrentId {
    type Error = String;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        InfoHash::from_hex(&s)
            .map(Self)
            .ok_or_else(|| format!("not a 40 character hex info hash: {}", clean_text(&s)))
    }
}

impl From<TorrentId> for String {
    fn from(id: TorrentId) -> Self {
        id.to_hex()
    }
}

impl fmt::Display for TorrentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for TorrentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TorrentId({})", self.to_hex())
    }
}

// Sources

/// Where a torrent comes from, as named by the user or agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TorrentSource {
    /// A `magnet:` URI.
    Magnet(String),
    /// A local .torrent file. Must be absolute: the daemon's working
    /// directory is unrelated to the caller's, so adapters make paths
    /// absolute before sending them.
    File(PathBuf),
}

impl TorrentSource {
    /// Reads a command line or tool argument: `magnet:` URIs are magnets,
    /// anything else is a file path (left as given).
    pub fn from_arg(arg: &str) -> Self {
        let lower = arg.get(..7).map(str::to_ascii_lowercase);
        if lower.as_deref() == Some("magnet:") {
            Self::Magnet(arg.to_owned())
        } else {
            Self::File(PathBuf::from(arg))
        }
    }
}

/// A source after it was read and parsed. Not serialized: it only travels
/// from `app` to the engine inside one process.
#[derive(Clone, Debug)]
pub enum LoadedSource {
    /// A parsed .torrent file and its original bytes (kept as the torrent copy).
    Torrent {
        /// The parsed metainfo.
        meta: Box<Metainfo>,
        /// The file exactly as read.
        bytes: Vec<u8>,
    },
    /// A parsed magnet link.
    Magnet(Magnet),
}

impl LoadedSource {
    /// The id this source will have once added.
    pub fn id(&self) -> TorrentId {
        match self {
            Self::Torrent { meta, .. } => TorrentId(meta.info_hash),
            Self::Magnet(m) => TorrentId(m.info_hash),
        }
    }
}

// Torrent state and replies

/// What a torrent is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TorrentState {
    /// A magnet link waiting for the info dictionary from peers.
    FetchingMetadata,
    /// Hashing existing data.
    Checking,
    /// Downloading.
    Downloading,
    /// Complete and uploading.
    Seeding,
    /// Paused by the user.
    Paused,
    /// Complete and stopped (seed ratio reached).
    Stopped,
    /// Stopped by an error, see `TorrentDetail::error`.
    Error,
}

impl TorrentState {
    /// Lower case name for text output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FetchingMetadata => "metadata",
            Self::Checking => "checking",
            Self::Downloading => "downloading",
            Self::Seeding => "seeding",
            Self::Paused => "paused",
            Self::Stopped => "stopped",
            Self::Error => "error",
        }
    }
}

/// One line per torrent, for `list`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TorrentSummary {
    /// The torrent's id.
    pub id: TorrentId,
    /// The name from the torrent. Data from strangers.
    pub name_from_torrent: SwarmText,
    /// Current state.
    pub state: TorrentState,
    /// Verified fraction, 0.0 to 1.0.
    pub progress: f64,
    /// Total size in bytes, 0 while fetching metadata.
    pub size: u64,
    /// Verified bytes held.
    pub have: u64,
    /// Bytes downloaded this session and before (from resume data).
    pub downloaded: u64,
    /// Bytes uploaded.
    pub uploaded: u64,
    /// Download rate in bytes per second.
    pub down_rate: u64,
    /// Upload rate in bytes per second.
    pub up_rate: u64,
    /// Connected peers.
    pub peers: u32,
    /// Seconds left at the current rate, if known.
    pub eta_secs: Option<u64>,
}

/// Full status of one torrent.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TorrentDetail {
    /// The same fields as in `list`.
    #[serde(flatten)]
    pub summary: TorrentSummary,
    /// Directory the torrent's files are stored in.
    pub save_path: PathBuf,
    /// Piece length in bytes, 0 while fetching metadata.
    pub piece_length: u32,
    /// Number of pieces, 0 while fetching metadata.
    pub piece_count: u32,
    /// Verified pieces.
    pub pieces_have: u32,
    /// Private torrent (BEP 27): no DHT, no PEX.
    pub private: bool,
    /// Comment from the torrent. Data from strangers.
    pub comment_from_torrent: Option<SwarmText>,
    /// The error that stopped the torrent, if any.
    pub error: Option<SwarmText>,
    /// Why there are no peers, when there are none (written by us).
    pub no_peers_reason: Option<String>,
}

/// Peer flags, the usual four plus direction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerFlags {
    /// We choke them.
    pub am_choking: bool,
    /// We want their pieces.
    pub am_interested: bool,
    /// They choke us.
    pub peer_choking: bool,
    /// They want our pieces.
    pub peer_interested: bool,
    /// They connected to us.
    pub incoming: bool,
}

/// One connected peer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PeerInfo {
    /// Remote address.
    pub addr: SocketAddr,
    /// Client name from the peer id or extension handshake. Data from strangers.
    pub client_from_peer: Option<SwarmText>,
    /// MSE/PE RC4 in use.
    pub encrypted: bool,
    /// Fraction of the torrent the peer has, 0.0 to 1.0.
    pub progress: f64,
    /// Rate we download from them, bytes per second.
    pub down_rate: u64,
    /// Rate we upload to them, bytes per second.
    pub up_rate: u64,
    /// Choke and interest flags.
    pub flags: PeerFlags,
    /// Transport of the connection.
    #[serde(default)]
    pub transport: PeerTransport,
}

/// The transport a peer connection runs over.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerTransport {
    /// TCP.
    #[default]
    Tcp,
    /// uTP (BEP 29).
    Utp,
}

impl PeerTransport {
    /// Lower case name for text output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Utp => "utp",
        }
    }
}

/// One file of a torrent.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FileInfo {
    /// Position in the torrent.
    pub index: u32,
    /// Path inside the torrent, components joined with `/`. Data from strangers.
    pub path_from_torrent: SwarmText,
    /// Size in bytes.
    pub size: u64,
    /// Verified bytes of this file.
    pub have: u64,
    /// Verified fraction, 0.0 to 1.0.
    pub progress: f64,
    /// Download priority: `skip`, `normal` or `high`.
    #[serde(default)]
    pub priority: FilePriority,
}

/// One tracker of a torrent.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TrackerInfo {
    /// Announce URL. Data from strangers.
    pub url: SwarmText,
    /// Tier, from 0.
    pub tier: u32,
    /// Last result: `ok`, `error`, or `not contacted`.
    pub status: String,
    /// Tracker warning or failure text. Data from strangers.
    pub message_from_tracker: Option<SwarmText>,
    /// Seeders reported.
    pub seeders: Option<u32>,
    /// Leechers reported.
    pub leechers: Option<u32>,
    /// Peers in the last response.
    pub peers: u32,
    /// Seconds to the next announce, if scheduled.
    pub next_announce_secs: Option<u64>,
}

/// Session totals.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SessionStats {
    /// Torrents in the session.
    pub torrents: u32,
    /// Torrents downloading or seeding.
    pub active: u32,
    /// Download rate, bytes per second.
    pub down_rate: u64,
    /// Upload rate, bytes per second.
    pub up_rate: u64,
    /// Bytes downloaded since the daemon started.
    pub downloaded: u64,
    /// Bytes uploaded since the daemon started.
    pub uploaded: u64,
    /// Connected peers over all torrents.
    pub peers: u32,
    /// DHT nodes in the routing table, `None` when DHT is off.
    pub dht_nodes: Option<u32>,
    /// TCP port we listen on, 0 when not listening.
    pub listen_port: u16,
    /// Failed peer handshakes since the daemon started, by cause (for
    /// example `plaintext refused`, `connect timeout`), inbound and outbound.
    #[serde(default)]
    pub handshake_failures: std::collections::BTreeMap<String, u64>,
}

/// One file in an inspect report.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct InspectFile {
    /// Path inside the torrent, joined with `/`. Data from strangers.
    pub path_from_torrent: SwarmText,
    /// Size in bytes.
    pub size: u64,
}

/// What a .torrent file or magnet link contains, without adding it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct InspectReport {
    /// The id it would get.
    pub id: TorrentId,
    /// `torrent` or `magnet`.
    pub kind: String,
    /// Name. Data from strangers.
    pub name_from_torrent: Option<SwarmText>,
    /// Total size, unknown for a magnet.
    pub size: Option<u64>,
    /// Piece length, unknown for a magnet.
    pub piece_length: Option<u32>,
    /// Number of pieces, unknown for a magnet.
    pub piece_count: Option<u32>,
    /// Private flag, unknown for a magnet.
    pub private: Option<bool>,
    /// Number of files, unknown for a magnet.
    pub file_count: Option<u32>,
    /// Files, at most [`INSPECT_FILES_MAX`]; `file_count` has the total.
    pub files: Vec<InspectFile>,
    /// Trackers, flattened over tiers, at most [`INSPECT_TRACKERS_MAX`]. Data from strangers.
    pub trackers: Vec<SwarmText>,
    /// Comment. Data from strangers.
    pub comment_from_torrent: Option<SwarmText>,
    /// Created by. Data from strangers.
    pub created_by: Option<SwarmText>,
    /// Creation date, Unix seconds.
    pub creation_date: Option<i64>,
}

/// Files listed in an [`InspectReport`].
pub const INSPECT_FILES_MAX: usize = 1000;
/// Trackers listed in an [`InspectReport`].
pub const INSPECT_TRACKERS_MAX: usize = 100;

impl InspectReport {
    /// Builds the report for a loaded source. Pure.
    pub fn of(source: &LoadedSource) -> Self {
        match source {
            LoadedSource::Torrent { meta, .. } => {
                let info = &meta.info;
                Self {
                    id: TorrentId(meta.info_hash),
                    kind: "torrent".into(),
                    name_from_torrent: Some(SwarmText::new(&info.name)),
                    size: Some(info.total_length),
                    piece_length: Some(info.piece_length),
                    piece_count: Some(info.piece_count()),
                    private: Some(info.private),
                    file_count: Some(u32::try_from(info.files.len()).unwrap_or(u32::MAX)),
                    files: info
                        .files
                        .iter()
                        .take(INSPECT_FILES_MAX)
                        .map(|f| InspectFile {
                            path_from_torrent: join_path(&f.path),
                            size: f.length,
                        })
                        .collect(),
                    trackers: meta
                        .announce_tiers
                        .iter()
                        .flatten()
                        .take(INSPECT_TRACKERS_MAX)
                        .map(|u| SwarmText::new(u))
                        .collect(),
                    comment_from_torrent: meta.comment.as_deref().map(SwarmText::new),
                    created_by: meta.created_by.as_deref().map(SwarmText::new),
                    creation_date: meta.creation_date,
                }
            }
            LoadedSource::Magnet(m) => Self {
                id: TorrentId(m.info_hash),
                kind: "magnet".into(),
                name_from_torrent: m.name.as_deref().map(SwarmText::new),
                size: None,
                piece_length: None,
                piece_count: None,
                private: None,
                file_count: None,
                files: Vec::new(),
                trackers: m
                    .trackers
                    .iter()
                    .take(INSPECT_TRACKERS_MAX)
                    .map(|u| SwarmText::new(u))
                    .collect(),
                comment_from_torrent: None,
                created_by: None,
                creation_date: None,
            },
        }
    }
}

/// Joins raw path components with `/` and cleans the result.
pub fn join_path(components: &[String]) -> SwarmText {
    SwarmText::new(&components.join("/"))
}

// Settings

/// Peer encryption policy (MSE/PE).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Encryption {
    /// RC4 only; plaintext peers are refused. The default (PLAN 4.2).
    #[default]
    Require,
    /// Offer RC4 and plaintext, pick RC4 when offered.
    Prefer,
}

/// Privacy mode (PLAN 4.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Privacy {
    /// HTTP, HTTPS and UDP trackers, DHT as configured.
    #[default]
    Standard,
    /// HTTPS trackers only, no UDP trackers, no DHT.
    Strict,
}

/// Which peer transports to use.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    /// Try uTP first, then TCP.
    #[default]
    Both,
    /// TCP only.
    Tcp,
}

/// Shows a proxy URL without its password: `socks5://user:***@host:port`.
/// A value that does not parse is shown as `invalid`, never as given.
pub fn redact_proxy(url: &str) -> String {
    ProxyConfig::parse(url).map_or_else(|_| "invalid".into(), |p| p.to_string())
}

/// Largest rate limit accepted, in KiB/s (about 10 GiB/s). 0 is unlimited.
pub const RATE_LIMIT_KIB_MAX: u32 = 10 * 1024 * 1024;
/// Most DHT bootstrap entries.
pub const DHT_BOOTSTRAP_MAX: usize = 32;

/// Every setting. Stored as `config.json`; missing keys take defaults.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    /// Every torrent is stored under this absolute directory.
    pub download_root: PathBuf,
    /// TCP and DHT port. 0 picks a free port.
    pub listen_port: u16,
    /// Peer encryption policy.
    pub encryption: Encryption,
    /// Privacy mode.
    pub privacy: Privacy,
    /// DHT on or off (always off in strict privacy and for private torrents).
    pub dht: bool,
    /// Download limit in KiB/s, 0 is unlimited.
    pub down_limit_kib: u32,
    /// Upload limit in KiB/s, 0 is unlimited.
    pub up_limit_kib: u32,
    /// Stop seeding at this upload ratio. `None` seeds forever.
    pub seed_ratio: Option<f64>,
    /// CLI starts a daemon when none is running.
    pub auto_start: bool,
    /// MCP may remove torrents with their data.
    pub mcp_allow_delete_data: bool,
    /// Local address for every outbound and listening socket.
    pub bind_address: Option<IpAddr>,
    /// Network interface every socket is bound to, for example a VPN's
    /// `tun0` (Linux only). No fallback when it is missing.
    pub bind_device: Option<String>,
    /// DHT bootstrap nodes, `host:port`.
    pub dht_bootstrap: Vec<String>,
    /// SOCKS5 proxy for outbound connections, `socks5://user:pass@host:port`.
    /// Holds the password: replies show it through [`redact_proxy`] only.
    pub proxy: Option<String>,
    /// Peer transports.
    pub transport: Transport,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            download_root: PathBuf::new(),
            listen_port: 6881,
            encryption: Encryption::Require,
            privacy: Privacy::Standard,
            dht: true,
            down_limit_kib: 0,
            up_limit_kib: 0,
            seed_ratio: None,
            auto_start: true,
            mcp_allow_delete_data: false,
            bind_address: None,
            bind_device: None,
            dht_bootstrap: vec![
                "router.bittorrent.com:6881".into(),
                "dht.transmissionbt.com:6881".into(),
                "router.utorrent.com:6881".into(),
            ],
            proxy: None,
            transport: Transport::Both,
        }
    }
}

/// Setting keys, as used by `wp config get/set` and in `config.json`.
pub const SETTING_KEYS: &[&str] = &[
    "download_root",
    "listen_port",
    "encryption",
    "privacy",
    "dht",
    "down_limit_kib",
    "up_limit_kib",
    "seed_ratio",
    "auto_start",
    "mcp_allow_delete_data",
    "bind_address",
    "bind_device",
    "dht_bootstrap",
    "proxy",
    "transport",
];

impl Settings {
    /// Every setting as `(key, value)` text, in [`SETTING_KEYS`] order.
    pub fn entries(&self) -> Vec<(&'static str, String)> {
        SETTING_KEYS
            .iter()
            .filter_map(|k| self.get(k).map(|v| (*k, v)))
            .collect()
    }

    /// One setting as text, `None` for an unknown key.
    pub fn get(&self, key: &str) -> Option<String> {
        let opt = |v: Option<String>| v.unwrap_or_else(|| "none".into());
        Some(match canonical_key(key)? {
            "download_root" => self.download_root.display().to_string(),
            "listen_port" => self.listen_port.to_string(),
            "encryption" => match self.encryption {
                Encryption::Require => "require".into(),
                Encryption::Prefer => "prefer".into(),
            },
            "privacy" => match self.privacy {
                Privacy::Standard => "standard".into(),
                Privacy::Strict => "strict".into(),
            },
            "dht" => on_off(self.dht),
            "down_limit_kib" => self.down_limit_kib.to_string(),
            "up_limit_kib" => self.up_limit_kib.to_string(),
            "seed_ratio" => opt(self.seed_ratio.map(|r| r.to_string())),
            "auto_start" => on_off(self.auto_start),
            "mcp_allow_delete_data" => on_off(self.mcp_allow_delete_data),
            "bind_address" => opt(self.bind_address.map(|a| a.to_string())),
            "bind_device" => opt(self.bind_device.clone()),
            "dht_bootstrap" => self.dht_bootstrap.join(","),
            "proxy" => opt(self.proxy.as_deref().map(redact_proxy)),
            "transport" => match self.transport {
                Transport::Both => "both".into(),
                Transport::Tcp => "tcp".into(),
            },
            _ => return None,
        })
    }

    /// Applies one validated change.
    pub fn apply(&mut self, change: &SettingChange) {
        match change {
            SettingChange::DownloadRoot(p) => self.download_root = p.clone(),
            SettingChange::ListenPort(p) => self.listen_port = *p,
            SettingChange::Encryption(e) => self.encryption = *e,
            SettingChange::Privacy(p) => self.privacy = *p,
            SettingChange::Dht(b) => self.dht = *b,
            SettingChange::DownLimitKib(n) => self.down_limit_kib = *n,
            SettingChange::UpLimitKib(n) => self.up_limit_kib = *n,
            SettingChange::SeedRatio(r) => self.seed_ratio = *r,
            SettingChange::AutoStart(b) => self.auto_start = *b,
            SettingChange::McpAllowDeleteData(b) => self.mcp_allow_delete_data = *b,
            SettingChange::BindAddress(a) => self.bind_address = *a,
            SettingChange::BindDevice(d) => self.bind_device = d.clone(),
            SettingChange::DhtBootstrap(v) => self.dht_bootstrap = v.clone(),
            SettingChange::Proxy(p) => self.proxy = p.clone(),
            SettingChange::Transport(t) => self.transport = *t,
        }
    }

    /// A copy safe to show: the proxy password is replaced by `***`.
    pub fn redacted(&self) -> Self {
        Self {
            proxy: self.proxy.as_deref().map(redact_proxy),
            ..self.clone()
        }
    }
}

fn on_off(b: bool) -> String {
    if b { "true".into() } else { "false".into() }
}

/// Maps a key (or its dotted alias `mcp.allow_delete_data`) to its canonical name.
fn canonical_key(key: &str) -> Option<&'static str> {
    let key = if key == "mcp.allow_delete_data" {
        "mcp_allow_delete_data"
    } else {
        key
    };
    SETTING_KEYS.iter().copied().find(|k| *k == key)
}

/// One validated change to [`Settings`].
#[derive(Clone, Debug, PartialEq)]
pub enum SettingChange {
    /// New absolute download root.
    DownloadRoot(PathBuf),
    /// New listen port.
    ListenPort(u16),
    /// New encryption policy.
    Encryption(Encryption),
    /// New privacy mode.
    Privacy(Privacy),
    /// DHT on or off.
    Dht(bool),
    /// Download limit, KiB/s.
    DownLimitKib(u32),
    /// Upload limit, KiB/s.
    UpLimitKib(u32),
    /// Seed ratio.
    SeedRatio(Option<f64>),
    /// Auto start.
    AutoStart(bool),
    /// MCP delete gate.
    McpAllowDeleteData(bool),
    /// Bind address.
    BindAddress(Option<IpAddr>),
    /// Bind device (Linux only).
    BindDevice(Option<String>),
    /// DHT bootstrap list.
    DhtBootstrap(Vec<String>),
    /// SOCKS5 proxy URL (validated), or none.
    Proxy(Option<String>),
    /// Peer transports.
    Transport(Transport),
}

impl SettingChange {
    /// Parses `wp config set <key> <value>`. Checks ranges and formats.
    pub fn parse(key: &str, value: &str) -> Result<Self, String> {
        let value = value.trim();
        let key = canonical_key(key).ok_or_else(|| {
            format!(
                "unknown setting {:?}, known: {}",
                clean_text(key),
                SETTING_KEYS.join(", ")
            )
        })?;
        let bad = |what: &str| format!("{key}: expected {what}, got {:?}", clean_text(value));
        let none = matches!(value, "" | "none" | "off" | "null");
        Ok(match key {
            "download_root" => {
                let p = PathBuf::from(value);
                if !is_absolute_anywhere(value) {
                    return Err(bad("an absolute directory path"));
                }
                Self::DownloadRoot(p)
            }
            "listen_port" => Self::ListenPort(value.parse().map_err(|_| bad("a port 0 to 65535"))?),
            "encryption" => Self::Encryption(match value {
                "require" => Encryption::Require,
                "prefer" => Encryption::Prefer,
                _ => return Err(bad("require or prefer")),
            }),
            "privacy" => Self::Privacy(match value {
                "standard" => Privacy::Standard,
                "strict" => Privacy::Strict,
                _ => return Err(bad("standard or strict")),
            }),
            "dht" => Self::Dht(parse_bool(value).ok_or_else(|| bad("true or false"))?),
            "down_limit_kib" => {
                Self::DownLimitKib(parse_limit(value).ok_or_else(|| bad(LIMIT_RANGE))?)
            }
            "up_limit_kib" => Self::UpLimitKib(parse_limit(value).ok_or_else(|| bad(LIMIT_RANGE))?),
            "seed_ratio" if none => Self::SeedRatio(None),
            "seed_ratio" => {
                let r: f64 = value
                    .parse()
                    .map_err(|_| bad("a ratio such as 2.0, or none"))?;
                if !r.is_finite() || r < 0.0 {
                    return Err(bad("a ratio of 0 or more, or none"));
                }
                Self::SeedRatio(Some(r))
            }
            "auto_start" => Self::AutoStart(parse_bool(value).ok_or_else(|| bad("true or false"))?),
            "mcp_allow_delete_data" => {
                Self::McpAllowDeleteData(parse_bool(value).ok_or_else(|| bad("true or false"))?)
            }
            "bind_device" if none => Self::BindDevice(None),
            "bind_device" => {
                if !cfg!(target_os = "linux") {
                    return Err("bind_device: only supported on Linux; use bind_address                                 with the VPN interface's address instead"
                        .into());
                }
                if !is_device_name(value) {
                    return Err(bad("a network interface name such as tun0, or none"));
                }
                Self::BindDevice(Some(value.to_owned()))
            }
            "bind_address" if none => Self::BindAddress(None),
            "bind_address" => Self::BindAddress(Some(
                value.parse().map_err(|_| bad("an IP address, or none"))?,
            )),
            "dht_bootstrap" => {
                let list: Vec<String> = value
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
                if list.len() > DHT_BOOTSTRAP_MAX || !list.iter().all(|s| is_host_port(s)) {
                    return Err(bad("a comma separated list of host:port"));
                }
                Self::DhtBootstrap(list)
            }
            "proxy" if none => Self::Proxy(None),
            "proxy" => {
                // The error names the problem, never the value: it may hold a password.
                ProxyConfig::parse(value).map_err(|e| {
                    format!("proxy: expected socks5://[user[:password]@]host[:port] ({e})")
                })?;
                Self::Proxy(Some(value.to_owned()))
            }
            "transport" => Self::Transport(match value {
                "both" => Transport::Both,
                "tcp" => Transport::Tcp,
                _ => return Err(bad("both or tcp")),
            }),
            _ => return Err(bad("a known key")),
        })
    }

    /// The canonical key this change sets.
    pub fn key(&self) -> &'static str {
        match self {
            Self::DownloadRoot(_) => "download_root",
            Self::ListenPort(_) => "listen_port",
            Self::Encryption(_) => "encryption",
            Self::Privacy(_) => "privacy",
            Self::Dht(_) => "dht",
            Self::DownLimitKib(_) => "down_limit_kib",
            Self::UpLimitKib(_) => "up_limit_kib",
            Self::SeedRatio(_) => "seed_ratio",
            Self::AutoStart(_) => "auto_start",
            Self::McpAllowDeleteData(_) => "mcp_allow_delete_data",
            Self::BindAddress(_) => "bind_address",
            Self::BindDevice(_) => "bind_device",
            Self::DhtBootstrap(_) => "dht_bootstrap",
            Self::Proxy(_) => "proxy",
            Self::Transport(_) => "transport",
        }
    }

    /// Settings only a person may change (`wp config set`), never MCP:
    /// download root, encryption, privacy, bind address, proxy, transport,
    /// and the MCP delete gate itself.
    pub fn is_security_sensitive(&self) -> bool {
        matches!(
            self,
            Self::DownloadRoot(_)
                | Self::Encryption(_)
                | Self::Privacy(_)
                | Self::BindAddress(_)
                | Self::BindDevice(_)
                | Self::McpAllowDeleteData(_)
                | Self::Proxy(_)
                | Self::Transport(_)
        )
    }
}

const LIMIT_RANGE: &str = "KiB/s from 0 (unlimited) to 10485760";

fn parse_limit(v: &str) -> Option<u32> {
    v.parse::<u32>().ok().filter(|n| *n <= RATE_LIMIT_KIB_MAX)
}

fn parse_bool(v: &str) -> Option<bool> {
    match v {
        "true" | "on" | "yes" | "1" => Some(true),
        "false" | "off" | "no" | "0" => Some(false),
        _ => None,
    }
}

/// True for `/x` and for Windows `C:\x` or `\\server\x`, on any host OS.
pub fn is_absolute_anywhere(p: &str) -> bool {
    let b = p.as_bytes();
    let drive =
        matches!(b, [l, b':', s, ..] if l.is_ascii_alphabetic() && (*s == b'\\' || *s == b'/'));
    p.starts_with('/') || p.starts_with('\\') || drive
}

/// A Linux interface name: 1 to 15 bytes, no `/`, whitespace or control.
fn is_device_name(s: &str) -> bool {
    (1..=15).contains(&s.len())
        && s != "."
        && s != ".."
        && !s
            .chars()
            .any(|c| c == '/' || c.is_whitespace() || c.is_control())
}

fn is_host_port(s: &str) -> bool {
    match s.rsplit_once(':') {
        Some((host, port)) => {
            !host.is_empty()
                && host.len() <= 253
                && !host.chars().any(|c| c.is_whitespace() || c.is_control())
                && port.parse::<u16>().is_ok_and(|p| p != 0)
        }
        None => false,
    }
}

// The snapshot

/// Everything the engine knows about one torrent, as of one snapshot.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TorrentView {
    /// Status, including the summary.
    pub detail: TorrentDetail,
    /// Connected peers.
    pub peers: Vec<PeerInfo>,
    /// Files, empty while fetching metadata.
    pub files: Vec<FileInfo>,
    /// Trackers.
    pub trackers: Vec<TrackerInfo>,
}

impl TorrentView {
    /// The torrent's id.
    pub fn id(&self) -> TorrentId {
        self.detail.summary.id
    }
}

/// The immutable view the engine publishes after each change. Queries read
/// only this. Torrents are in the order they were added.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    /// Counts up with every published snapshot.
    pub generation: u64,
    /// Current settings.
    pub settings: Settings,
    /// Every torrent.
    pub torrents: Vec<TorrentView>,
    /// Session totals.
    pub stats: SessionStats,
}

impl Snapshot {
    /// The torrent with this exact id.
    pub fn torrent(&self, id: TorrentId) -> Option<&TorrentView> {
        self.torrents.iter().find(|t| t.id() == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_text_strips_control_and_bidi() {
        assert_eq!(clean_text("a\u{1b}[31mb\nc\u{202e}d\te"), "a[31mbcde");
        assert_eq!(clean_text("plain name.iso"), "plain name.iso");
    }

    #[test]
    fn clean_text_caps_length_on_char_boundary() {
        let long = "\u{e9}".repeat(DISPLAY_TEXT_MAX);
        let out = clean_text(&long);
        assert!(out.len() <= DISPLAY_TEXT_MAX);
        assert!(out.ends_with("..."));
        let exact = "x".repeat(DISPLAY_TEXT_MAX);
        assert_eq!(clean_text(&exact), exact);
    }

    #[test]
    fn swarm_text_is_cleaned_when_deserialized() {
        let t: SwarmText = serde_json::from_str("\"evil\\u001b]0;x\\u0007name\"").unwrap();
        assert_eq!(t.as_str(), "evil]0;xname");
        assert_eq!(serde_json::to_string(&t).unwrap(), "\"evil]0;xname\"");
    }

    #[test]
    fn file_info_priority_defaults_to_normal() {
        let json = r#"{"index":2,"path_from_torrent":"a/b","size":5,"have":0,"progress":0.0}"#;
        let f: FileInfo = serde_json::from_str(json).unwrap();
        assert_eq!(f.priority, FilePriority::Normal);
        let skip = FileInfo {
            priority: FilePriority::Skip,
            ..f
        };
        let out = serde_json::to_value(&skip).unwrap();
        assert_eq!(out["priority"], "skip");
        assert_eq!(out["index"], 2);
    }

    #[test]
    fn torrent_id_serde_is_hex() {
        let id = TorrentId::from(InfoHash([0xab; 20]));
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, format!("\"{}\"", "ab".repeat(20)));
        assert_eq!(serde_json::from_str::<TorrentId>(&json).unwrap(), id);
        assert!(serde_json::from_str::<TorrentId>("\"abc\"").is_err());
        assert_eq!(id.short(8), "abababab");
    }

    #[test]
    fn source_from_arg() {
        assert_eq!(
            TorrentSource::from_arg("MAGNET:?xt=x"),
            TorrentSource::Magnet("MAGNET:?xt=x".into())
        );
        assert_eq!(
            TorrentSource::from_arg("a.torrent"),
            TorrentSource::File(PathBuf::from("a.torrent"))
        );
        assert_eq!(
            TorrentSource::from_arg("m"),
            TorrentSource::File("m".into())
        );
    }

    #[test]
    fn settings_round_trip_and_defaults() {
        let s = Settings::default();
        assert_eq!(s.encryption, Encryption::Require);
        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(serde_json::from_str::<Settings>(&json).unwrap(), s);
        let partial: Settings = serde_json::from_str("{\"auto_start\": false}").unwrap();
        assert!(!partial.auto_start);
        assert_eq!(partial.listen_port, 6881);
        assert!(serde_json::from_str::<Settings>("{\"nope\": 1}").is_err());
    }

    #[test]
    fn setting_changes_parse_and_apply() {
        let mut s = Settings::default();
        for (k, v) in [
            ("listen_port", "51413"),
            ("encryption", "require"),
            ("privacy", "strict"),
            ("dht", "off"),
            ("down_limit_kib", "100"),
            ("up_limit_kib", "0"),
            ("seed_ratio", "1.5"),
            ("auto_start", "false"),
            ("mcp.allow_delete_data", "true"),
            ("bind_address", "127.0.0.1"),
            ("dht_bootstrap", "a.example:1, b.example:2"),
            ("download_root", "/srv/dl"),
        ] {
            let c = SettingChange::parse(k, v).unwrap();
            s.apply(&c);
        }
        assert_eq!(s.listen_port, 51413);
        assert_eq!(s.encryption, Encryption::Require);
        assert_eq!(s.privacy, Privacy::Strict);
        assert!(!s.dht);
        assert_eq!(s.down_limit_kib, 100);
        assert_eq!(s.seed_ratio, Some(1.5));
        assert!(s.mcp_allow_delete_data);
        assert_eq!(s.dht_bootstrap, vec!["a.example:1", "b.example:2"]);
        assert_eq!(s.get("bind_address").as_deref(), Some("127.0.0.1"));
        assert_eq!(s.get("mcp.allow_delete_data").as_deref(), Some("true"));
        assert_eq!(s.entries().len(), SETTING_KEYS.len());
        assert_eq!(s.get("nope"), None);
    }

    #[test]
    fn setting_changes_reject_bad_values() {
        for (k, v) in [
            ("nope", "1"),
            ("listen_port", "70000"),
            ("encryption", "maybe"),
            ("down_limit_kib", "99999999"),
            ("down_limit_kib", "-1"),
            ("seed_ratio", "-1"),
            ("seed_ratio", "NaN"),
            ("bind_address", "not an ip"),
            ("dht_bootstrap", "nohostport"),
            ("download_root", "relative/dir"),
        ] {
            assert!(SettingChange::parse(k, v).is_err(), "{k}={v}");
        }
        assert!(SettingChange::parse("download_root", "C:\\dl").is_ok());
    }

    #[test]
    fn proxy_and_transport() {
        let mut s = Settings::default();
        assert_eq!(s.get("proxy").as_deref(), Some("none"));
        assert_eq!(s.get("transport").as_deref(), Some("both"));
        let c = SettingChange::parse("proxy", "socks5://alice:s3cret@127.0.0.1:9050").unwrap();
        s.apply(&c);
        let shown = s.get("proxy").unwrap();
        assert!(
            shown.contains("alice") && !shown.contains("s3cret"),
            "{shown}"
        );
        let json = serde_json::to_string(&s.redacted()).unwrap();
        assert!(!json.contains("s3cret"), "{json}");
        assert_eq!(
            s.proxy.as_deref(),
            Some("socks5://alice:s3cret@127.0.0.1:9050")
        );
        let err = SettingChange::parse("proxy", "http://bob:hunter2@x:1").unwrap_err();
        assert!(!err.contains("hunter2"), "{err}");
        s.apply(&SettingChange::parse("proxy", "none").unwrap());
        assert_eq!(s.proxy, None);
        s.apply(&SettingChange::parse("transport", "tcp").unwrap());
        assert_eq!(s.transport, Transport::Tcp);
        assert!(SettingChange::parse("transport", "utp").is_err());
        let json = serde_json::to_string(&s).unwrap();
        assert!(json.contains("\"transport\":\"tcp\""), "{json}");
        assert_eq!(redact_proxy("junk"), "invalid");
    }

    #[test]
    fn security_keys() {
        let sensitive: Vec<_> = SETTING_KEYS
            .iter()
            .filter(|k| {
                let v = match **k {
                    "download_root" => "/x",
                    "encryption" => "prefer",
                    "privacy" => "standard",
                    "bind_address" | "bind_device" => "none",
                    "dht_bootstrap" => "a:1",
                    "seed_ratio" | "proxy" => "none",
                    "transport" => "tcp",
                    "listen_port" | "down_limit_kib" | "up_limit_kib" => "1",
                    _ => "true",
                };
                SettingChange::parse(k, v).unwrap().is_security_sensitive()
            })
            .copied()
            .collect();
        assert_eq!(
            sensitive,
            vec![
                "download_root",
                "encryption",
                "privacy",
                "mcp_allow_delete_data",
                "bind_address",
                "bind_device",
                "proxy",
                "transport"
            ]
        );
    }

    #[test]
    fn bind_device_is_linux_only() {
        assert_eq!(
            SettingChange::parse("bind_device", "none").unwrap(),
            SettingChange::BindDevice(None)
        );
        let tun = SettingChange::parse("bind_device", "tun0");
        if cfg!(target_os = "linux") {
            let mut s = Settings::default();
            s.apply(&tun.unwrap());
            assert_eq!(s.get("bind_device").as_deref(), Some("tun0"));
            for bad in ["a/b", "has space", "much-too-long-name", ".."] {
                assert!(SettingChange::parse("bind_device", bad).is_err(), "{bad}");
            }
        } else {
            let err = tun.unwrap_err();
            assert!(err.contains("only supported on Linux"), "{err}");
        }
        assert_eq!(Settings::default().bind_device, None);
    }
}
