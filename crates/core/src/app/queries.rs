//! Queries: read the published snapshot, never change state.
//!
//! [`run`] is pure: it answers from a [`Snapshot`]. [`ask`] is the entry the
//! daemon uses: it first reads a local .torrent for `Inspect`, then calls
//! [`run`]. [`inspect_source`] answers `Inspect` with no daemon at all.

use serde::{Deserialize, Serialize};

use super::model::{Encryption, Privacy, Transport};
use super::model::{
    FileInfo, InspectReport, LoadedSource, PeerInfo, SessionStats, Settings, Snapshot,
    TorrentDetail, TorrentSource, TorrentSummary, TorrentView, TrackerInfo,
};
use super::{AppError, load_source, parse_magnet, resolve_id};

/// Everything that reads state. Ids are full ids or unique hex prefixes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Query {
    /// All torrents, one summary each.
    ListTorrents,
    /// Full status of one torrent.
    TorrentStatus(String),
    /// Peers of one torrent.
    Peers(String),
    /// Files of one torrent.
    Files(String),
    /// Trackers of one torrent.
    Trackers(String),
    /// Session totals.
    Stats,
    /// Current settings.
    GetConfig,
    /// What a .torrent file or magnet link contains, without adding it.
    Inspect(TorrentSource),
}

/// The answer to a [`Query`], one variant per query.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryReply {
    /// For `ListTorrents`.
    Torrents(Vec<TorrentSummary>),
    /// For `TorrentStatus`.
    Torrent(Box<TorrentDetail>),
    /// For `Peers`.
    Peers(Vec<PeerInfo>),
    /// For `Files`.
    Files(Vec<FileInfo>),
    /// For `Trackers`.
    Trackers(Vec<TrackerInfo>),
    /// For `Stats`.
    Stats(SessionStats),
    /// For `GetConfig`.
    Config(Box<Settings>),
    /// For `Inspect`.
    Inspect(Box<InspectReport>),
}

/// Answers a query from a snapshot. Pure. `Inspect` of a file source needs
/// the file read first: use [`ask`] or [`inspect_source`] for that.
pub fn run(snapshot: &Snapshot, q: Query) -> Result<QueryReply, AppError> {
    let one = |prefix: &str| -> Result<&TorrentView, AppError> {
        let id = resolve_id(snapshot, prefix)?;
        snapshot
            .torrent(id)
            .ok_or_else(|| AppError::NotFound(id.to_hex()))
    };
    Ok(match q {
        Query::ListTorrents => QueryReply::Torrents(
            snapshot
                .torrents
                .iter()
                .map(|t| t.detail.summary.clone())
                .collect(),
        ),
        Query::TorrentStatus(id) => QueryReply::Torrent(Box::new(one(&id)?.detail.clone())),
        Query::Peers(id) => QueryReply::Peers(one(&id)?.peers.clone()),
        Query::Files(id) => QueryReply::Files(one(&id)?.files.clone()),
        Query::Trackers(id) => QueryReply::Trackers(one(&id)?.trackers.clone()),
        Query::Stats => QueryReply::Stats(snapshot.stats.clone()),
        Query::GetConfig => QueryReply::Config(Box::new(snapshot.settings.redacted())),
        Query::Inspect(TorrentSource::Magnet(uri)) => inspect(&parse_magnet(&uri)?),
        Query::Inspect(TorrentSource::File(_)) => {
            return Err(AppError::Invalid(
                "inspecting a file needs it read first (app::queries::ask)".into(),
            ));
        }
    })
}

/// Answers a query, reading a local .torrent first for `Inspect`.
pub async fn ask(snapshot: &Snapshot, q: Query) -> Result<QueryReply, AppError> {
    match q {
        Query::Inspect(source) => inspect_source(&source)
            .await
            .map(|r| QueryReply::Inspect(Box::new(r))),
        other => run(snapshot, other),
    }
}

/// Inspects a source without any daemon (`wp inspect`).
pub async fn inspect_source(source: &TorrentSource) -> Result<InspectReport, AppError> {
    Ok(InspectReport::of(&load_source(source).await?))
}

/// Why a setting does not take effect as written, when another setting
/// overrides it: strict privacy turns DHT off and forces encryption; a proxy
/// turns DHT, listening and uTP off. `None` when the value applies. Pure.
pub fn overridden(s: &Settings, key: &str) -> Option<String> {
    let strict = s.privacy == Privacy::Strict;
    let proxy = s.proxy.is_some();
    let because = |what: &str| -> Option<String> {
        match (strict, proxy) {
            (true, true) => Some(format!("{what}: strict privacy and proxy")),
            (true, false) => Some(format!("{what}: strict privacy")),
            (false, true) => Some(format!("{what}: proxy")),
            (false, false) => None,
        }
    };
    match key {
        "dht" if s.dht => because("off"),
        "encryption" if strict && s.encryption != Encryption::Require => {
            Some("require: strict privacy".into())
        }
        "listen_port" if proxy => Some("not listening: proxy".into()),
        "transport" if proxy && s.transport != Transport::Tcp => Some("tcp only: proxy".into()),
        _ => None,
    }
}

fn inspect(source: &LoadedSource) -> QueryReply {
    QueryReply::Inspect(Box::new(InspectReport::of(source)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::model::{SwarmText, TorrentId, TorrentState};
    use crate::id::InfoHash;
    use crate::testkit::TorrentBuilder;

    fn view(byte: u8, name: &str) -> TorrentView {
        TorrentView {
            detail: TorrentDetail {
                summary: TorrentSummary {
                    id: TorrentId::from(InfoHash([byte; 20])),
                    name_from_torrent: SwarmText::new(name),
                    state: TorrentState::Seeding,
                    progress: 1.0,
                    size: 10,
                    have: 10,
                    downloaded: 10,
                    uploaded: 0,
                    down_rate: 0,
                    up_rate: 0,
                    peers: 0,
                    eta_secs: None,
                },
                save_path: "/dl".into(),
                piece_length: 16384,
                piece_count: 1,
                pieces_have: 1,
                private: false,
                comment_from_torrent: None,
                error: None,
                no_peers_reason: Some("no trackers".into()),
            },
            peers: vec![],
            files: vec![],
            trackers: vec![],
        }
    }

    fn snapshot() -> Snapshot {
        Snapshot {
            torrents: vec![view(0xaa, "a"), view(0xab, "b"), view(0x12, "c")],
            ..Snapshot::default()
        }
    }

    #[test]
    fn list_and_status() {
        let s = snapshot();
        let QueryReply::Torrents(list) = run(&s, Query::ListTorrents).unwrap() else {
            panic!()
        };
        assert_eq!(list.len(), 3);
        let QueryReply::Torrent(d) = run(&s, Query::TorrentStatus("ab".into())).unwrap() else {
            panic!()
        };
        assert_eq!(d.summary.name_from_torrent.as_str(), "b");
        assert!(matches!(
            run(&s, Query::TorrentStatus("a".into())),
            Err(AppError::Ambiguous(_))
        ));
        assert!(matches!(
            run(&s, Query::Peers("ff".into())),
            Err(AppError::NotFound(_))
        ));
        assert!(matches!(
            run(&s, Query::Files("1".into())),
            Ok(QueryReply::Files(_))
        ));
        assert!(matches!(
            run(&s, Query::Trackers("12".into())),
            Ok(QueryReply::Trackers(_))
        ));
        assert!(matches!(run(&s, Query::Stats), Ok(QueryReply::Stats(_))));
        assert!(matches!(
            run(&s, Query::GetConfig),
            Ok(QueryReply::Config(_))
        ));
        let mut secret = snapshot();
        secret.settings.proxy = Some("socks5://u:pw123@h:1".into());
        let QueryReply::Config(c) = run(&secret, Query::GetConfig).unwrap() else {
            panic!()
        };
        assert_eq!(c.proxy.as_deref(), Some("socks5://u:***@h:1"));
    }

    #[test]
    fn overrides_show_the_effective_state() {
        let mut s = Settings::default();
        for key in crate::app::model::SETTING_KEYS {
            assert_eq!(overridden(&s, key), None, "{key}");
        }
        s.privacy = Privacy::Strict;
        s.encryption = Encryption::Prefer;
        assert_eq!(
            overridden(&s, "dht").as_deref(),
            Some("off: strict privacy")
        );
        assert_eq!(
            overridden(&s, "encryption").as_deref(),
            Some("require: strict privacy")
        );
        assert_eq!(overridden(&s, "listen_port"), None);
        s.proxy = Some("socks5://127.0.0.1:9050".into());
        assert_eq!(
            overridden(&s, "dht").as_deref(),
            Some("off: strict privacy and proxy")
        );
        assert_eq!(
            overridden(&s, "listen_port").as_deref(),
            Some("not listening: proxy")
        );
        assert_eq!(
            overridden(&s, "transport").as_deref(),
            Some("tcp only: proxy")
        );
        s.dht = false;
        assert_eq!(overridden(&s, "dht"), None);
    }

    #[test]
    fn inspect_magnet_is_pure() {
        let q = Query::Inspect(TorrentSource::Magnet(
            "magnet:?xt=urn:btih:c12fe1c06bba254a9dc9f519b335aa7c1367a88a&dn=Name%1b&tr=udp%3A%2F%2Ft".into(),
        ));
        let QueryReply::Inspect(r) = run(&Snapshot::default(), q).unwrap() else {
            panic!()
        };
        assert_eq!(r.kind, "magnet");
        assert_eq!(r.name_from_torrent.unwrap().as_str(), "Name");
        assert_eq!(r.trackers.len(), 1);
        assert!(
            run(
                &Snapshot::default(),
                Query::Inspect(TorrentSource::File("x".into()))
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn inspect_file_without_daemon() {
        let built = TorrentBuilder::new("multi\u{7}")
            .file(&["dir", "a.bin"], vec![1u8; 100])
            .file(&["b.bin"], vec![2u8; 50])
            .announce("http://t.example/announce")
            .comment("hello")
            .build();
        let path = std::env::temp_dir().join(format!("wp-inspect-{}.torrent", std::process::id()));
        std::fs::write(&path, &built.torrent_bytes).unwrap();
        let r = inspect_source(&TorrentSource::File(path)).await.unwrap();
        assert_eq!(r.id, TorrentId::from(built.info_hash));
        assert_eq!(r.name_from_torrent.unwrap().as_str(), "multi");
        assert_eq!(r.size, Some(150));
        assert_eq!(r.file_count, Some(2));
        assert_eq!(r.files[0].path_from_torrent.as_str(), "dir/a.bin");
        assert_eq!(r.comment_from_torrent.unwrap().as_str(), "hello");
        assert_eq!(r.trackers[0].as_str(), "http://t.example/announce");
    }
}
