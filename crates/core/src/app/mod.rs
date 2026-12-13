//! Commands and queries: the one layer both the CLI and MCP adapters call.
//!
//! An adapter turns its input into a [`Request`], sends it over IPC, and the
//! daemon answers it with [`handle`]. Every rule (download root confinement,
//! limit ranges, the MCP delete gate, settings MCP may not change, id prefix
//! resolution) lives in [`commands`] and [`queries`], never in an adapter.

pub mod commands;
pub mod model;
pub mod queries;

use std::fmt;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::engine::{self, EngineError, EngineHandle};
use crate::{magnet, metainfo};
use commands::{Command, CommandOutcome};
use model::{LoadedSource, SettingChange, Snapshot, TorrentId, TorrentSource, clean_text};
use queries::{Query, QueryReply};

/// IPC and request format version. Bump on any incompatible change to
/// [`Request`], [`Reply`] or the types inside them.
pub const PROTOCOL_VERSION: u32 = 1;

/// Who sent a request. Some rules depend on it (the delete gate, settings
/// that only a person may change).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// `wp` on the command line, a person.
    Cli,
    /// `wp mcp`, an AI agent.
    Mcp,
}

/// What a request asks for.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestBody {
    /// Change state.
    Command(Command),
    /// Read state.
    Query(Query),
}

impl From<Command> for RequestBody {
    fn from(c: Command) -> Self {
        Self::Command(c)
    }
}

impl From<Query> for RequestBody {
    fn from(q: Query) -> Self {
        Self::Query(q)
    }
}

/// One request from an adapter. The same type is an IPC frame and the
/// result of every MCP tool mapping.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Request {
    /// Who sent it.
    pub origin: Origin,
    /// What it asks.
    pub body: RequestBody,
}

impl Request {
    /// A command request.
    pub fn command(origin: Origin, cmd: Command) -> Self {
        Self {
            origin,
            body: RequestBody::Command(cmd),
        }
    }

    /// A query request.
    pub fn query(origin: Origin, q: Query) -> Self {
        Self {
            origin,
            body: RequestBody::Query(q),
        }
    }
}

/// A successful answer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplyBody {
    /// A command ran. Never a snapshot.
    Command(CommandOutcome),
    /// A query's answer.
    Query(QueryReply),
}

/// The answer to a [`Request`]. Serialized as `{"Ok": ...}` or `{"Err": ...}`.
pub type Reply = Result<ReplyBody, AppError>;

/// Why a request failed. The message is written by us, safe to show.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "message", rename_all = "snake_case")]
pub enum AppError {
    /// Bad input: a malformed id, path, source or value.
    Invalid(String),
    /// No torrent matches the id or prefix.
    NotFound(String),
    /// A prefix matches more than one torrent.
    Ambiguous(String),
    /// The torrent is already in the session.
    AlreadyExists(String),
    /// A rule refused the request for this origin (delete gate, protected settings).
    Refused(String),
    /// Reading a local file failed.
    Io(String),
    /// The engine failed or has stopped.
    Engine(String),
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(m) => write!(f, "invalid: {m}"),
            Self::NotFound(m) => write!(f, "not found: {m}"),
            Self::Ambiguous(m) => write!(f, "ambiguous: {m}"),
            Self::AlreadyExists(m) => write!(f, "already added: {m}"),
            Self::Refused(m) => write!(f, "refused: {m}"),
            Self::Io(m) => write!(f, "io: {m}"),
            Self::Engine(m) => write!(f, "engine: {m}"),
        }
    }
}

impl std::error::Error for AppError {}

impl From<EngineError> for AppError {
    fn from(e: EngineError) -> Self {
        match e {
            EngineError::NotFound(id) => Self::NotFound(id.to_hex()),
            EngineError::AlreadyExists(id) => Self::AlreadyExists(id.to_hex()),
            other => Self::Engine(other.to_string()),
        }
    }
}

/// Answers one request against the engine. The daemon's IPC handler.
/// `protected_dirs` are waypoint's own directories (config and data): a
/// download root may not contain them or lie inside them.
pub async fn handle(engine: &EngineHandle, req: Request, protected_dirs: &[PathBuf]) -> Reply {
    if let RequestBody::Command(Command::SetConfig { key, value }) = &req.body
        && let Ok(SettingChange::DownloadRoot(root)) = SettingChange::parse(key, value)
    {
        check_download_root(&root, protected_dirs)?;
    }
    match req.body {
        RequestBody::Command(cmd) => commands::execute(engine, req.origin, cmd)
            .await
            .map(ReplyBody::Command),
        RequestBody::Query(q) => queries::ask(&engine.snapshot(), q)
            .await
            .map(ReplyBody::Query),
    }
}

/// Reads (size capped) and parses a source. File sources must be absolute.
pub async fn load_source(source: &TorrentSource) -> Result<LoadedSource, AppError> {
    match source {
        TorrentSource::Magnet(uri) => parse_magnet(uri),
        TorrentSource::File(path) => {
            check_torrent_path(&path.to_string_lossy(), cfg!(windows))?;
            let bytes = engine::read_torrent_file(path).await.map_err(|e| {
                AppError::Io(format!(
                    "{}: {}",
                    clean_text(&path.display().to_string()),
                    clean_text(&e.to_string())
                ))
            })?;
            parse_torrent(bytes)
        }
    }
}

/// A local .torrent path must be a plain absolute path on this machine: a
/// drive letter path (`C:\...`) on Windows, `/...` elsewhere. Network and
/// device paths (`\\host\share`, `//host`, `\\?\`, `\\.\`) are refused on
/// every OS: opening one would connect to another machine (on Windows over
/// SMB, sending the user's credentials). Pure.
pub fn check_torrent_path(path: &str, windows: bool) -> Result<(), AppError> {
    let bad = |why: &str| AppError::Invalid(format!("torrent path {}: {why}", clean_text(path)));
    refuse_network_path(path)?;
    let b = path.as_bytes();
    let slash = |c: u8| c == b'\\' || c == b'/';
    let ok = if windows {
        matches!(b, [l, b':', s, ..] if l.is_ascii_alphabetic() && slash(*s))
    } else {
        b.first() == Some(&b'/')
    };
    if ok {
        Ok(())
    } else if windows {
        Err(bad(
            "must be absolute, starting with a drive letter such as C:\\",
        ))
    } else {
        Err(bad("must be absolute, starting with /"))
    }
}

/// Refuses a path that starts with two slashes of either kind (`\\host\share`,
/// `//host/share`, `\\?\`, `\\.\`): a network or device path. Adapters call it
/// on the raw argument, before making a path absolute, since joining such a
/// path to a working directory hides it. Pure.
pub fn refuse_network_path(path: &str) -> Result<(), AppError> {
    let slash = |c: u8| c == b'\\' || c == b'/';
    if matches!(path.as_bytes(), [a, c, ..] if slash(*a) && slash(*c)) {
        return Err(AppError::Invalid(format!(
            "torrent path {}: network and device paths are not allowed",
            clean_text(path)
        )));
    }
    Ok(())
}

/// A download root may not contain waypoint's own directories, nor lie
/// inside one: a torrent could otherwise overwrite config.json or the IPC
/// token. Compares resolved paths when they exist, cleaned paths otherwise,
/// ignoring case on Windows.
pub fn check_download_root(root: &Path, protected: &[PathBuf]) -> Result<(), AppError> {
    let root_n = normalise(root);
    for dir in protected {
        let dir_n = normalise(dir);
        if root_n.starts_with(&dir_n) || dir_n.starts_with(&root_n) {
            return Err(AppError::Refused(format!(
                "download_root {} overlaps waypoint's own directory {}",
                clean_text(&root.display().to_string()),
                clean_text(&dir.display().to_string())
            )));
        }
    }
    Ok(())
}

/// Resolves symlinks when the path exists, else drops `.` and folds `..`.
/// Lower case on Windows, where paths ignore case.
fn normalise(p: &Path) -> PathBuf {
    let mut lexical = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                lexical.pop();
            }
            other => lexical.push(other),
        }
    }
    // Resolve the nearest existing ancestor (symlinks such as macOS /var,
    // Windows 8.3 short names) and put the missing tail back on.
    let mut existing = lexical.clone();
    let mut tail = Vec::new();
    let resolved = loop {
        if let Ok(real) = std::fs::canonicalize(&existing) {
            let mut out = real;
            out.extend(tail.iter().rev());
            break out;
        }
        match (
            existing.file_name().map(ToOwned::to_owned),
            existing.parent(),
        ) {
            (Some(name), Some(parent)) => {
                tail.push(name);
                existing = parent.to_path_buf();
            }
            _ => break lexical,
        }
    };
    if cfg!(windows) {
        let s = resolved.to_string_lossy();
        // canonicalize gives \\?\C:\..., plain paths give C:\...
        PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(&s).to_lowercase())
    } else {
        resolved
    }
}

/// Parses .torrent bytes. Pure.
pub fn parse_torrent(bytes: Vec<u8>) -> Result<LoadedSource, AppError> {
    let meta = metainfo::parse(&bytes).map_err(|e| {
        AppError::Invalid(format!(
            "not a valid .torrent: {}",
            clean_text(&e.to_string())
        ))
    })?;
    Ok(LoadedSource::Torrent {
        meta: Box::new(meta),
        bytes,
    })
}

/// Parses a magnet URI. Pure.
pub fn parse_magnet(uri: &str) -> Result<LoadedSource, AppError> {
    magnet::parse(uri).map(LoadedSource::Magnet).map_err(|e| {
        AppError::Invalid(format!(
            "not a valid magnet link: {}",
            clean_text(&e.to_string())
        ))
    })
}

/// Resolves a full id or a unique hex prefix of one, like git. Case is ignored.
pub fn resolve_id(snapshot: &Snapshot, prefix: &str) -> Result<TorrentId, AppError> {
    let p = prefix.trim().to_ascii_lowercase();
    if p.is_empty() || p.len() > 40 || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::Invalid(format!(
            "a torrent id is 1 to 40 hex characters, got {:?}",
            clean_text(prefix)
        )));
    }
    let mut matches = snapshot
        .torrents
        .iter()
        .map(|t| t.id())
        .filter(|id| id.to_hex().starts_with(&p));
    match (matches.next(), matches.next()) {
        (Some(id), None) => Ok(id),
        (None, _) => Err(AppError::NotFound(format!("no torrent with id {p}"))),
        (Some(_), Some(_)) => Err(AppError::Ambiguous(format!(
            "{p} matches more than one torrent, give more characters"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_and_device_paths_are_refused_everywhere() {
        for windows in [true, false] {
            for bad in [
                r"\\host\share\a.torrent",
                r"\\host@SSL\x\a.torrent",
                r"\\host@443\x",
                r"\\?\UNC\host\share\a.torrent",
                r"\\?\C:\a.torrent",
                r"\\.\pipe\x",
                r"\\.\C:\a.torrent",
                "//host/share/a.torrent",
                r"/\host\share",
                r"\/host",
                "relative.torrent",
                "",
                "C:a.torrent",
            ] {
                assert!(
                    check_torrent_path(bad, windows).is_err(),
                    "{bad:?} windows={windows}"
                );
            }
        }
        assert!(check_torrent_path(r"C:\Users\me\a.torrent", true).is_ok());
        assert!(check_torrent_path("d:/x/a.torrent", true).is_ok());
        assert!(check_torrent_path("/home/me/a.torrent", true).is_err());
        assert!(check_torrent_path("/home/me/a.torrent", false).is_ok());
        assert!(check_torrent_path(r"C:\x\a.torrent", false).is_err());
        let err = check_torrent_path("rel", cfg!(windows)).unwrap_err();
        assert!(err.to_string().contains("absolute"), "{err}");
    }

    #[tokio::test]
    async fn load_source_refuses_unc_before_any_io() {
        let unc = TorrentSource::File(PathBuf::from(r"\\192.0.2.1\share\a.torrent"));
        assert!(matches!(
            load_source(&unc).await,
            Err(AppError::Invalid(ref m)) if m.contains("network")
        ));
    }

    #[test]
    fn download_root_may_not_overlap_own_dirs() {
        let base = std::env::temp_dir().join(format!("wp-root-check-{}", std::process::id()));
        let data = base.join("data");
        let config = base.join("config");
        let protected = [config.clone(), data.clone()];
        for bad in [
            data.clone(),
            data.join("downloads"),
            base.clone(),
            config.join("x"),
            data.join("x").join(".."),
        ] {
            assert!(
                matches!(
                    check_download_root(&bad, &protected),
                    Err(AppError::Refused(_))
                ),
                "{bad:?}"
            );
        }
        assert!(check_download_root(&base.join("downloads"), &protected).is_ok());
        assert!(check_download_root(&base.join("data2"), &protected).is_ok());
        if cfg!(windows) {
            let upper = PathBuf::from(data.to_string_lossy().to_uppercase());
            assert!(check_download_root(&upper, &protected).is_err());
        }
    }

    /// The same directory under another name (a symlink, a Windows 8.3
    /// short name) is caught, also for a root that does not exist yet.
    #[test]
    fn download_root_check_sees_through_aliases() {
        let base = std::env::temp_dir().join(format!(
            "wp-root-alias-long-directory-name-{}",
            std::process::id()
        ));
        let home = base.join("home-directory-long-name");
        std::fs::create_dir_all(&home).unwrap();
        let protected = [home.clone()];
        // A missing tail under an existing ancestor.
        assert!(check_download_root(&home.join("no").join("such"), &protected).is_err());
        let alias: Option<PathBuf> = alias_of(&home);
        if let Some(alias) = alias {
            assert_ne!(alias, home);
            for root in [
                alias.clone(),
                alias.join("dl"),
                alias.join("dl").join("deeper"),
            ] {
                assert!(check_download_root(&root, &protected).is_err(), "{root:?}");
            }
            assert!(check_download_root(&home.join("dl"), &[alias]).is_err());
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Another name for `dir`: a symlink on unix, the 8.3 short name on
    /// Windows (`None` when the volume has short names turned off).
    #[cfg(unix)]
    fn alias_of(dir: &Path) -> Option<PathBuf> {
        let link = dir.with_extension("link");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(dir, &link).unwrap();
        Some(link)
    }

    #[cfg(windows)]
    fn alias_of(dir: &Path) -> Option<PathBuf> {
        use std::os::windows::process::CommandExt;
        let out = std::process::Command::new("cmd")
            .raw_arg(format!(
                "/d /c for %I in (\"{}\") do @echo %~sI",
                dir.display()
            ))
            .output()
            .ok()?;
        let short = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        (out.status.success() && !short.is_empty() && Path::new(&short) != dir)
            .then(|| PathBuf::from(short))
    }
}
