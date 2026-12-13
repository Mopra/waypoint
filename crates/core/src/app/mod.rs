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

use serde::{Deserialize, Serialize};

use crate::engine::{self, EngineError, EngineHandle};
use crate::{magnet, metainfo};
use commands::{Command, CommandOutcome};
use model::{LoadedSource, Snapshot, TorrentId, TorrentSource, clean_text};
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
pub async fn handle(engine: &EngineHandle, req: Request) -> Reply {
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
            if !path.is_absolute() {
                return Err(AppError::Invalid(format!(
                    "torrent path must be absolute: {}",
                    clean_text(&path.display().to_string())
                )));
            }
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
