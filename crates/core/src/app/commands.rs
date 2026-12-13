//! Commands: change state, return `()` or a new id, never snapshots.
//!
//! [`execute`] checks every rule, then sends one [`EngineCommand`]. Rules:
//! subdirectories stay under the download root, ids resolve as unique hex
//! prefixes, rate limits are in range, MCP may not delete data unless the
//! user allowed it, and MCP may not change security settings.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::model::{
    RATE_LIMIT_KIB_MAX, SettingChange, Snapshot, TorrentId, TorrentSource, clean_text,
    is_absolute_anywhere,
};
use super::{AppError, Origin, load_source, resolve_id};
use crate::engine::{EngineCommand, EngineHandle, Selection};
use crate::storage::{FilePriority, sanitise_path};

/// Longest subdirectory argument accepted, in bytes.
pub const SUBDIR_MAX: usize = 1024;

/// One torrent (by id or unique prefix) or every torrent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    /// Every torrent.
    All,
    /// One torrent, by full id or unique hex prefix.
    One(String),
}

impl Target {
    /// `all` means every torrent, anything else is an id or prefix.
    pub fn from_arg(arg: &str) -> Self {
        if arg.eq_ignore_ascii_case("all") {
            Self::All
        } else {
            Self::One(arg.to_owned())
        }
    }
}

/// Everything that changes state.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Command {
    /// Add a .torrent file (absolute path, read by the daemon, size capped)
    /// or a magnet link, optionally into a relative subdirectory of the
    /// download root, optionally paused.
    AddTorrent {
        /// Where it comes from.
        source: TorrentSource,
        /// Relative subdirectory under the download root.
        subdir: Option<String>,
        /// Add without starting.
        paused: bool,
    },
    /// Pause one or all.
    Pause(Target),
    /// Resume one or all.
    Resume(Target),
    /// Remove a torrent, optionally with its downloaded data.
    Remove {
        /// Id or unique prefix.
        id: String,
        /// Also delete the files. Gated for MCP.
        delete_data: bool,
    },
    /// Set rate limits in KiB/s, 0 is unlimited, `None` leaves it as it is.
    SetLimits {
        /// Download limit.
        down_kib: Option<u32>,
        /// Upload limit.
        up_kib: Option<u32>,
    },
    /// Hash the data of one torrent again.
    Recheck(String),
    /// Set the download priority of some files of one torrent, by the index
    /// the `Files` query shows. `Skip` stops further downloads of a file and
    /// never deletes bytes already on disk.
    SetFilePriority {
        /// Id or unique prefix.
        id: String,
        /// File indexes, at least one. Duplicates are ignored.
        files: Vec<usize>,
        /// The new priority.
        priority: FilePriority,
    },
    /// Change one setting (see `model::SETTING_KEYS`).
    SetConfig {
        /// Setting key.
        key: String,
        /// New value as text.
        value: String,
    },
    /// Save state and stop the daemon.
    Shutdown,
}

/// What a command returns: nothing, or the id of an added torrent. Never a
/// snapshot (CQRS: read state with a query).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandOutcome {
    /// It ran.
    Done,
    /// A torrent was added with this id.
    Added(TorrentId),
}

/// The message an agent gets when the delete gate refuses it.
pub const DELETE_GATE_MESSAGE: &str = "deleting data over MCP is turned off. Ask the user to run \
     `wp remove <id> --delete-data`, or to allow it with `wp config set mcp_allow_delete_data true`";

/// Checks the rules for `cmd` from `origin` and runs it on the engine.
pub async fn execute(
    engine: &EngineHandle,
    origin: Origin,
    cmd: Command,
) -> Result<CommandOutcome, AppError> {
    let snapshot = engine.snapshot();
    let engine_cmd = match cmd {
        Command::AddTorrent {
            source,
            subdir,
            paused,
        } => {
            let subdir = subdir.as_deref().map(check_subdir).transpose()?;
            let source = load_source(&source).await?;
            let id = source.id();
            if snapshot.torrent(id).is_some() {
                return Err(AppError::AlreadyExists(id.to_hex()));
            }
            engine
                .send(EngineCommand::Add {
                    source,
                    subdir,
                    paused,
                })
                .await?;
            return Ok(CommandOutcome::Added(id));
        }
        Command::Pause(target) => EngineCommand::Pause(select(&snapshot, &target)?),
        Command::Resume(target) => EngineCommand::Resume(select(&snapshot, &target)?),
        Command::Remove { id, delete_data } => {
            if delete_data && origin == Origin::Mcp && !snapshot.settings.mcp_allow_delete_data {
                return Err(AppError::Refused(DELETE_GATE_MESSAGE.into()));
            }
            EngineCommand::Remove {
                id: resolve_id(&snapshot, &id)?,
                delete_data,
            }
        }
        Command::SetLimits { down_kib, up_kib } => {
            let mut changes = Vec::new();
            if let Some(n) = down_kib {
                changes.push(SettingChange::DownLimitKib(check_limit(n)?));
            }
            if let Some(n) = up_kib {
                changes.push(SettingChange::UpLimitKib(check_limit(n)?));
            }
            if changes.is_empty() {
                return Err(AppError::Invalid(
                    "give a download or an upload limit".into(),
                ));
            }
            EngineCommand::ChangeSettings(changes)
        }
        Command::Recheck(id) => EngineCommand::Recheck(resolve_id(&snapshot, &id)?),
        Command::SetFilePriority {
            id,
            files,
            priority,
        } => {
            let id = resolve_id(&snapshot, &id)?;
            let count = snapshot.torrent(id).map_or(0, |t| t.files.len());
            let files = check_file_indexes(&files, count)?;
            EngineCommand::SetFilePriorities {
                id,
                files: files.into_iter().map(|i| (i, priority)).collect(),
            }
        }
        Command::SetConfig { key, value } => {
            let change = SettingChange::parse(&key, &value).map_err(AppError::Invalid)?;
            if origin == Origin::Mcp && change.is_security_sensitive() {
                return Err(AppError::Refused(format!(
                    "{} can only be changed by a person with `wp config set`",
                    change.key()
                )));
            }
            EngineCommand::ChangeSettings(vec![change])
        }
        Command::Shutdown => EngineCommand::Shutdown,
    };
    engine.send(engine_cmd).await?;
    Ok(CommandOutcome::Done)
}

/// A subdirectory must be relative, without `..`, and safe on every OS. Returns
/// the sanitised relative path (joined under the download root by the engine).
pub fn check_subdir(raw: &str) -> Result<PathBuf, AppError> {
    let bad = |why: &str| AppError::Invalid(format!("subdirectory {:?} {why}", clean_text(raw)));
    if raw.len() > SUBDIR_MAX {
        return Err(bad("is too long"));
    }
    if is_absolute_anywhere(raw) {
        return Err(bad("must be relative to the download root"));
    }
    let parts: Vec<String> = raw.split(['/', '\\']).map(str::to_owned).collect();
    if parts.iter().any(|p| p == "..") {
        return Err(bad("must not contain `..`"));
    }
    sanitise_path(&parts).map_err(|e| bad(&format!("is not allowed ({e})")))
}

fn check_limit(n: u32) -> Result<u32, AppError> {
    if n > RATE_LIMIT_KIB_MAX {
        return Err(AppError::Invalid(format!(
            "rate limit {n} KiB/s is over the maximum of {RATE_LIMIT_KIB_MAX}"
        )));
    }
    Ok(n)
}

/// File indexes must name files of a torrent whose file list is known.
/// Returns them sorted, without duplicates.
pub fn check_file_indexes(files: &[usize], file_count: usize) -> Result<Vec<usize>, AppError> {
    if file_count == 0 {
        return Err(AppError::Invalid(
            "the file list is not known yet (metadata is still being fetched)".into(),
        ));
    }
    if files.is_empty() {
        return Err(AppError::Invalid("give at least one file index".into()));
    }
    if let Some(bad) = files.iter().find(|i| **i >= file_count) {
        return Err(AppError::Invalid(format!(
            "file index {bad} is out of range, the torrent has {file_count} files (0 to {})",
            file_count - 1
        )));
    }
    let mut out = files.to_vec();
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

fn select(snapshot: &Snapshot, target: &Target) -> Result<Selection, AppError> {
    match target {
        Target::All => Ok(Selection::All),
        Target::One(prefix) => resolve_id(snapshot, prefix).map(Selection::One),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::model::{Settings, TorrentState};
    use crate::app::queries::{self, Query, QueryReply};
    use crate::engine::{Engine, EngineConfig};
    use crate::id::InfoHash;
    use crate::testkit::TorrentBuilder;

    /// A fresh engine in its own directories, so parallel tests never share
    /// persisted torrents. No DHT, any free port.
    async fn engine_with(settings: Settings) -> EngineHandle {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("wp-app-test-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Engine::start(EngineConfig {
            settings: Settings {
                download_root: dir.join("root"),
                dht: false,
                listen_port: 0,
                ..settings
            },
            data_dir: dir.join("data"),
            config_file: None,
        })
        .await
        .unwrap()
    }

    async fn engine() -> EngineHandle {
        engine_with(Settings::default()).await
    }

    fn write_torrent(name: &str, data: &[u8]) -> (PathBuf, TorrentId) {
        let built = TorrentBuilder::single(name, data.to_vec())
            .announce("http://t.example/a")
            .build();
        let path = std::env::temp_dir().join(format!(
            "wp-app-{}-{}.torrent",
            std::process::id(),
            built.info_hash.to_hex()
        ));
        std::fs::write(&path, &built.torrent_bytes).unwrap();
        (path, TorrentId::from(built.info_hash))
    }

    async fn add(e: &EngineHandle, name: &str, paused: bool) -> TorrentId {
        let (path, id) = write_torrent(name, name.as_bytes());
        let cmd = Command::AddTorrent {
            source: TorrentSource::File(path),
            subdir: None,
            paused,
        };
        assert_eq!(
            execute(e, Origin::Cli, cmd).await.unwrap(),
            CommandOutcome::Added(id)
        );
        id
    }

    fn state(e: &EngineHandle, id: TorrentId) -> TorrentState {
        e.snapshot().torrent(id).unwrap().detail.summary.state
    }

    #[tokio::test]
    async fn add_list_pause_resume_remove() {
        let e = engine().await;
        let id = add(&e, "first.bin", false).await;
        let QueryReply::Torrents(list) = queries::run(&e.snapshot(), Query::ListTorrents).unwrap()
        else {
            panic!("wrong reply")
        };
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, id);
        assert_eq!(list[0].name_from_torrent.as_str(), "first.bin");
        assert_eq!(state(&e, id), TorrentState::Downloading);

        let prefix = id.short(6);
        execute(&e, Origin::Cli, Command::Pause(Target::One(prefix.clone())))
            .await
            .unwrap();
        assert_eq!(state(&e, id), TorrentState::Paused);
        execute(&e, Origin::Cli, Command::Resume(Target::All))
            .await
            .unwrap();
        assert_eq!(state(&e, id), TorrentState::Downloading);

        let again = Command::AddTorrent {
            source: TorrentSource::File(write_torrent("first.bin", b"first.bin").0),
            subdir: None,
            paused: false,
        };
        assert!(matches!(
            execute(&e, Origin::Cli, again).await,
            Err(AppError::AlreadyExists(_))
        ));

        execute(
            &e,
            Origin::Cli,
            Command::Remove {
                id: prefix,
                delete_data: true,
            },
        )
        .await
        .unwrap();
        assert!(e.snapshot().torrents.is_empty());
    }

    #[tokio::test]
    async fn add_paused_with_subdir() {
        let e = engine().await;
        let (path, id) = write_torrent("sub.bin", b"sub");
        let cmd = Command::AddTorrent {
            source: TorrentSource::File(path),
            subdir: Some("movies/new".into()),
            paused: true,
        };
        execute(&e, Origin::Mcp, cmd).await.unwrap();
        let snap = e.snapshot();
        let t = snap.torrent(id).unwrap();
        assert_eq!(t.detail.summary.state, TorrentState::Paused);
        assert!(
            t.detail
                .save_path
                .ends_with(PathBuf::from("movies").join("new"))
        );
        assert!(t.detail.save_path.starts_with(&snap.settings.download_root));
    }

    #[tokio::test]
    async fn add_magnet() {
        let e = engine().await;
        let hash = "c12fe1c06bba254a9dc9f519b335aa7c1367a88a";
        let cmd = Command::AddTorrent {
            source: TorrentSource::Magnet(format!("magnet:?xt=urn:btih:{hash}&dn=Some+Name")),
            subdir: None,
            paused: false,
        };
        let CommandOutcome::Added(id) = execute(&e, Origin::Cli, cmd).await.unwrap() else {
            panic!("no id")
        };
        assert_eq!(id.to_hex(), hash);
        assert_eq!(state(&e, id), TorrentState::FetchingMetadata);
    }

    #[test]
    fn subdir_rules() {
        for bad in [
            "..", "a/../b", "a\\..\\b", "/abs", "\\abs", "C:\\x", "c:/x", "C:x", "", "a/\0",
        ] {
            assert!(check_subdir(bad).is_err(), "{bad:?}");
        }
        assert_eq!(check_subdir("a/b").unwrap(), PathBuf::from("a").join("b"));
        assert_eq!(check_subdir("a\\b").unwrap(), PathBuf::from("a").join("b"));
        assert!(check_subdir(&"x".repeat(SUBDIR_MAX + 1)).is_err());
    }

    #[tokio::test]
    async fn subdir_rejected_for_every_origin() {
        let e = engine().await;
        for origin in [Origin::Cli, Origin::Mcp] {
            for sub in ["../escape", "/etc", "C:\\Windows"] {
                let (path, _) = write_torrent("esc.bin", b"esc");
                let cmd = Command::AddTorrent {
                    source: TorrentSource::File(path),
                    subdir: Some(sub.into()),
                    paused: false,
                };
                assert!(matches!(
                    execute(&e, origin, cmd).await,
                    Err(AppError::Invalid(_))
                ));
            }
        }
        assert!(e.snapshot().torrents.is_empty());
    }

    #[tokio::test]
    async fn relative_and_bad_sources_rejected() {
        let e = engine().await;
        let rel = Command::AddTorrent {
            source: TorrentSource::File("relative.torrent".into()),
            subdir: None,
            paused: false,
        };
        assert!(matches!(
            execute(&e, Origin::Cli, rel).await,
            Err(AppError::Invalid(_))
        ));
        let missing = Command::AddTorrent {
            source: TorrentSource::File(std::env::temp_dir().join("wp-does-not-exist.torrent")),
            subdir: None,
            paused: false,
        };
        assert!(matches!(
            execute(&e, Origin::Cli, missing).await,
            Err(AppError::Io(_))
        ));
        let junk_path =
            std::env::temp_dir().join(format!("wp-junk-{}.torrent", std::process::id()));
        std::fs::write(&junk_path, b"not bencode").unwrap();
        let junk = Command::AddTorrent {
            source: TorrentSource::File(junk_path),
            subdir: None,
            paused: false,
        };
        assert!(matches!(
            execute(&e, Origin::Cli, junk).await,
            Err(AppError::Invalid(_))
        ));
        let magnet = Command::AddTorrent {
            source: TorrentSource::Magnet("magnet:?dn=x".into()),
            subdir: None,
            paused: false,
        };
        assert!(matches!(
            execute(&e, Origin::Cli, magnet).await,
            Err(AppError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn delete_gate_per_origin() {
        let e = engine().await;
        let id = add(&e, "gate.bin", false).await;
        let remove = |delete_data| Command::Remove {
            id: id.to_hex(),
            delete_data,
        };

        let refused = execute(&e, Origin::Mcp, remove(true)).await;
        assert!(matches!(refused, Err(AppError::Refused(ref m)) if m.contains("wp remove")));
        assert!(e.snapshot().torrent(id).is_some());

        execute(&e, Origin::Mcp, remove(false)).await.unwrap();
        assert!(e.snapshot().torrent(id).is_none());

        let id = add(&e, "gate.bin", false).await;
        execute(
            &e,
            Origin::Cli,
            Command::Remove {
                id: id.to_hex(),
                delete_data: true,
            },
        )
        .await
        .unwrap();

        let allowing = engine_with(Settings {
            mcp_allow_delete_data: true,
            ..Settings::default()
        })
        .await;
        let id = add(&allowing, "gate2.bin", false).await;
        execute(
            &allowing,
            Origin::Mcp,
            Command::Remove {
                id: id.to_hex(),
                delete_data: true,
            },
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn mcp_cannot_change_security_settings() {
        let e = engine().await;
        for (key, value) in [
            ("download_root", "/tmp/elsewhere"),
            ("encryption", "prefer"),
            ("privacy", "standard"),
            ("bind_address", "127.0.0.1"),
            ("proxy", "socks5://127.0.0.1:9050"),
            ("transport", "tcp"),
            ("mcp_allow_delete_data", "true"),
        ] {
            let cmd = Command::SetConfig {
                key: key.into(),
                value: value.into(),
            };
            assert!(
                matches!(
                    execute(&e, Origin::Mcp, cmd.clone()).await,
                    Err(AppError::Refused(_))
                ),
                "{key}"
            );
            execute(&e, Origin::Cli, cmd).await.unwrap();
        }
        assert!(e.snapshot().settings.mcp_allow_delete_data);
        let ok = Command::SetConfig {
            key: "seed_ratio".into(),
            value: "2".into(),
        };
        execute(&e, Origin::Mcp, ok).await.unwrap();
        assert_eq!(e.snapshot().settings.seed_ratio, Some(2.0));
        let bad = Command::SetConfig {
            key: "listen_port".into(),
            value: "x".into(),
        };
        assert!(matches!(
            execute(&e, Origin::Cli, bad).await,
            Err(AppError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn set_limits_ranges() {
        let e = engine().await;
        execute(
            &e,
            Origin::Mcp,
            Command::SetLimits {
                down_kib: Some(500),
                up_kib: None,
            },
        )
        .await
        .unwrap();
        let s = &e.snapshot().settings;
        assert_eq!((s.down_limit_kib, s.up_limit_kib), (500, 0));
        let over = Command::SetLimits {
            down_kib: None,
            up_kib: Some(RATE_LIMIT_KIB_MAX + 1),
        };
        assert!(matches!(
            execute(&e, Origin::Cli, over).await,
            Err(AppError::Invalid(_))
        ));
        let none = Command::SetLimits {
            down_kib: None,
            up_kib: None,
        };
        assert!(matches!(
            execute(&e, Origin::Cli, none).await,
            Err(AppError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn id_prefix_resolution() {
        let e = engine().await;
        // Find two torrents whose ids share a first hex digit.
        let mut by_first: std::collections::HashMap<char, TorrentId> = Default::default();
        let mut pair = None;
        for i in 0..64 {
            let id = add(&e, &format!("p{i}.bin"), true).await;
            let c = id.to_hex().chars().next().unwrap();
            if let Some(other) = by_first.insert(c, id) {
                pair = Some((other, id, c));
                break;
            }
        }
        let (a, b, c) = pair.unwrap();
        let amb = execute(&e, Origin::Cli, Command::Recheck(c.to_string())).await;
        assert!(matches!(amb, Err(AppError::Ambiguous(_))));
        execute(&e, Origin::Cli, Command::Recheck(a.to_hex().to_uppercase()))
            .await
            .unwrap();
        execute(&e, Origin::Cli, Command::Recheck(b.to_hex()))
            .await
            .unwrap();
        let missing = InfoHash([0; 20]).to_hex();
        let all_ids: Vec<_> = e.snapshot().torrents.iter().map(|t| t.id()).collect();
        if !all_ids.iter().any(|i| i.to_hex() == missing) {
            assert!(matches!(
                execute(&e, Origin::Cli, Command::Recheck(missing)).await,
                Err(AppError::NotFound(_))
            ));
        }
        for bad in ["", "xyz", &"a".repeat(41)] {
            assert!(matches!(
                execute(&e, Origin::Cli, Command::Pause(Target::One(bad.into()))).await,
                Err(AppError::Invalid(_))
            ));
        }
    }

    #[tokio::test]
    async fn shutdown_stops_the_engine() {
        let e = engine().await;
        execute(&e, Origin::Cli, Command::Shutdown).await.unwrap();
        e.stopped().await;
        assert!(matches!(
            execute(&e, Origin::Cli, Command::Pause(Target::All)).await,
            Err(AppError::Engine(_))
        ));
    }

    #[test]
    fn file_index_rules() {
        assert_eq!(check_file_indexes(&[2, 0, 2], 3).unwrap(), vec![0, 2]);
        assert!(matches!(
            check_file_indexes(&[3], 3),
            Err(AppError::Invalid(ref m)) if m.contains("out of range")
        ));
        assert!(check_file_indexes(&[], 3).is_err());
        assert!(matches!(
            check_file_indexes(&[0], 0),
            Err(AppError::Invalid(ref m)) if m.contains("not known yet")
        ));
        assert!(check_file_indexes(&[usize::MAX], 1).is_err());
    }

    #[tokio::test]
    async fn set_file_priority_validates_indexes() {
        let e = engine().await;
        let built = TorrentBuilder::new("multi")
            .file(&["a.bin"], vec![1u8; 100])
            .file(&["dir", "b.bin"], vec![2u8; 50])
            .announce("http://t.example/a")
            .build();
        let path = std::env::temp_dir().join(format!(
            "wp-app-prio-{}-{}.torrent",
            std::process::id(),
            built.info_hash.to_hex()
        ));
        std::fs::write(&path, &built.torrent_bytes).unwrap();
        let id = TorrentId::from(built.info_hash);
        execute(
            &e,
            Origin::Cli,
            Command::AddTorrent {
                source: TorrentSource::File(path),
                subdir: None,
                paused: true,
            },
        )
        .await
        .unwrap();
        let set = |files: Vec<usize>, priority| Command::SetFilePriority {
            id: id.short(8),
            files,
            priority,
        };
        for origin in [Origin::Cli, Origin::Mcp] {
            execute(&e, origin, set(vec![1, 0, 1], FilePriority::Skip))
                .await
                .unwrap();
            execute(&e, origin, set(vec![0], FilePriority::High))
                .await
                .unwrap();
            assert!(matches!(
                execute(&e, origin, set(vec![2], FilePriority::Normal)).await,
                Err(AppError::Invalid(_))
            ));
            assert!(matches!(
                execute(&e, origin, set(vec![], FilePriority::Normal)).await,
                Err(AppError::Invalid(_))
            ));
        }
        let missing = Command::SetFilePriority {
            id: "ff".repeat(20),
            files: vec![0],
            priority: FilePriority::Skip,
        };
        if e.snapshot()
            .torrent(TorrentId::from(InfoHash([0xff; 20])))
            .is_none()
        {
            assert!(matches!(
                execute(&e, Origin::Cli, missing).await,
                Err(AppError::NotFound(_))
            ));
        }

        // A magnet without metadata has no file list yet.
        let hash = "d12fe1c06bba254a9dc9f519b335aa7c1367a88a";
        let magnet = Command::AddTorrent {
            source: TorrentSource::Magnet(format!("magnet:?xt=urn:btih:{hash}")),
            subdir: None,
            paused: true,
        };
        execute(&e, Origin::Cli, magnet).await.unwrap();
        let early = Command::SetFilePriority {
            id: hash.into(),
            files: vec![0],
            priority: FilePriority::Skip,
        };
        assert!(matches!(
            execute(&e, Origin::Cli, early).await,
            Err(AppError::Invalid(ref m)) if m.contains("not known yet")
        ));
    }

    #[test]
    fn set_file_priority_serde() {
        let cmd = Command::SetFilePriority {
            id: "ab".into(),
            files: vec![0, 3],
            priority: FilePriority::High,
        };
        let json = serde_json::to_string(&cmd).unwrap();
        assert_eq!(
            json,
            r#"{"set_file_priority":{"id":"ab","files":[0,3],"priority":"high"}}"#
        );
        assert_eq!(serde_json::from_str::<Command>(&json).unwrap(), cmd);
    }

    #[test]
    fn target_from_arg() {
        assert_eq!(Target::from_arg("ALL"), Target::All);
        assert_eq!(Target::from_arg("abc"), Target::One("abc".into()));
    }
}
