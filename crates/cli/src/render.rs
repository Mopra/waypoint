//! Prints replies as text or JSON.
//!
//! Every string from the swarm already arrives cleaned (`SwarmText`), so
//! nothing here can print terminal escapes from strangers.

use std::path::Path;

use serde::Serialize;

use waypoint_core::app::commands::CommandOutcome;
use waypoint_core::app::model::{
    FileInfo, FilePriority, InspectReport, PeerInfo, SessionStats, Settings, TorrentDetail,
    TorrentSummary, TrackerInfo,
};
use waypoint_core::app::queries::{self, QueryReply};
use waypoint_core::app::{AppError, ReplyBody};

/// Hex characters of an id shown in tables.
const SHORT_ID: usize = 8;

/// Pretty JSON of any reply part.
pub fn json<T: Serialize>(value: &T) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}"))
}

/// JSON for a failed request: `{"error": {"kind": ..., "message": ...}}`.
pub fn error_json(err: &AppError) -> String {
    json(&serde_json::json!({ "error": err }))
}

/// Text for a successful reply.
pub fn text(body: &ReplyBody) -> String {
    match body {
        ReplyBody::Command(o) => outcome(o),
        ReplyBody::Query(q) => query(q),
    }
}

/// JSON for a successful reply: the outcome or query reply itself.
pub fn body_json(body: &ReplyBody) -> String {
    match body {
        ReplyBody::Command(o) => json(o),
        ReplyBody::Query(q) => json(q),
    }
}

fn outcome(o: &CommandOutcome) -> String {
    match o {
        CommandOutcome::Done => "ok".into(),
        CommandOutcome::Added(id) => id.to_hex(),
    }
}

/// Text for a query reply.
pub fn query(q: &QueryReply) -> String {
    match q {
        QueryReply::Torrents(list) => torrents(list),
        QueryReply::Torrent(d) => detail(d),
        QueryReply::Peers(p) => peers(p),
        QueryReply::Files(f) => files(f),
        QueryReply::Trackers(t) => trackers(t),
        QueryReply::Stats(s) => stats(s),
        QueryReply::Config(s) => settings(s),
        QueryReply::Inspect(r) => inspect(r),
    }
}

/// The two rate limits, `unlimited` for 0.
pub fn limits(s: &Settings) -> String {
    let one = |kib: u32| {
        if kib == 0 {
            "unlimited".to_string()
        } else {
            format!("{kib} KiB/s")
        }
    };
    key_values(&[("down", one(s.down_limit_kib)), ("up", one(s.up_limit_kib))])
}

/// `key = value` lines.
pub fn settings(s: &Settings) -> String {
    s.entries()
        .into_iter()
        .map(|(k, _)| format!("{k} = {}", setting_value(s, k)))
        .collect::<Vec<_>>()
        .join("\n")
}

/// One setting as text, with the effective state when another setting
/// overrides it, for example `true (off: strict privacy)`.
pub fn setting_value(s: &Settings, key: &str) -> String {
    let value = if key == "download_root" {
        display_path(&s.download_root)
    } else {
        s.get(key).unwrap_or_default()
    };
    match queries::overridden(s, key) {
        Some(why) => format!("{value} ({why})"),
        None => value,
    }
}

/// A path for people: one kind of separator, the platform's.
pub fn display_path(p: &Path) -> String {
    let s = p.display().to_string();
    if cfg!(windows) {
        s.replace('/', "\\")
    } else {
        s
    }
}

fn torrents(list: &[TorrentSummary]) -> String {
    if list.is_empty() {
        return "no torrents".into();
    }
    table(
        &[
            "ID", "STATE", "DONE", "SIZE", "DOWN", "UP", "PEERS", "ETA", "NAME",
        ],
        list.iter()
            .map(|t| {
                vec![
                    t.id.short(SHORT_ID),
                    t.state.as_str().into(),
                    percent(t.progress),
                    bytes(t.size),
                    rate(t.down_rate),
                    rate(t.up_rate),
                    t.peers.to_string(),
                    t.eta_secs.map_or_else(|| "-".into(), duration),
                    t.name_from_torrent.to_string(),
                ]
            })
            .collect(),
    )
}

fn detail(d: &TorrentDetail) -> String {
    let s = &d.summary;
    let mut lines = vec![
        ("name", s.name_from_torrent.to_string()),
        ("id", s.id.to_hex()),
        ("state", s.state.as_str().into()),
        (
            "progress",
            format!("{} of {}", percent(s.progress), bytes(s.size)),
        ),
        (
            "pieces",
            format!(
                "{} of {} x {}",
                d.pieces_have,
                d.piece_count,
                bytes(u64::from(d.piece_length))
            ),
        ),
        (
            "down",
            format!("{} ({} total)", rate(s.down_rate), bytes(s.downloaded)),
        ),
        (
            "up",
            format!("{} ({} total)", rate(s.up_rate), bytes(s.uploaded)),
        ),
        ("peers", s.peers.to_string()),
        ("eta", s.eta_secs.map_or_else(|| "-".into(), duration)),
        ("save path", display_path(&d.save_path)),
        ("private", yes_no(d.private)),
    ];
    if let Some(c) = &d.comment_from_torrent {
        lines.push(("comment", c.to_string()));
    }
    if let Some(e) = &d.error {
        lines.push(("error", e.to_string()));
    }
    if let Some(r) = &d.no_peers_reason {
        lines.push(("no peers", r.clone()));
    }
    key_values(&lines)
}

fn peers(list: &[PeerInfo]) -> String {
    if list.is_empty() {
        return "no peers".into();
    }
    table(
        &[
            "ADDRESS", "CLIENT", "NET", "ENC", "DONE", "DOWN", "UP", "FLAGS",
        ],
        list.iter()
            .map(|p| {
                let f = p.flags;
                let flags: String = [
                    (f.am_interested, 'd'),
                    (f.peer_choking, 'c'),
                    (f.peer_interested, 'u'),
                    (f.am_choking, 'C'),
                    (f.incoming, 'I'),
                ]
                .iter()
                .filter(|(on, _)| *on)
                .map(|(_, c)| *c)
                .collect();
                vec![
                    p.addr.to_string(),
                    p.client_from_peer
                        .as_ref()
                        .map_or_else(|| "?".into(), ToString::to_string),
                    p.transport.as_str().into(),
                    yes_no(p.encrypted),
                    percent(p.progress),
                    rate(p.down_rate),
                    rate(p.up_rate),
                    flags,
                ]
            })
            .collect(),
    )
}

fn files(list: &[FileInfo]) -> String {
    if list.is_empty() {
        return "no files yet".into();
    }
    table(
        &["#", "PRIORITY", "DONE", "SIZE", "PATH"],
        list.iter()
            .map(|f| {
                vec![
                    f.index.to_string(),
                    priority(f.priority).into(),
                    percent(f.progress),
                    bytes(f.size),
                    f.path_from_torrent.to_string(),
                ]
            })
            .collect(),
    )
}

fn trackers(list: &[TrackerInfo]) -> String {
    if list.is_empty() {
        return "no trackers".into();
    }
    let opt = |v: Option<u32>| v.map_or_else(|| "-".into(), |n| n.to_string());
    table(
        &[
            "TIER", "STATUS", "SEEDS", "LEECH", "PEERS", "NEXT", "URL", "MESSAGE",
        ],
        list.iter()
            .map(|t| {
                vec![
                    t.tier.to_string(),
                    t.status.clone(),
                    opt(t.seeders),
                    opt(t.leechers),
                    t.peers.to_string(),
                    t.next_announce_secs.map_or_else(|| "-".into(), duration),
                    t.url.to_string(),
                    t.message_from_tracker
                        .as_ref()
                        .map_or_else(String::new, ToString::to_string),
                ]
            })
            .collect(),
    )
}

fn stats(s: &SessionStats) -> String {
    let failures = if s.handshake_failures.is_empty() {
        "none".to_string()
    } else {
        s.handshake_failures
            .iter()
            .map(|(cause, n)| format!("{n} {cause}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    key_values(&[
        ("torrents", format!("{} ({} active)", s.torrents, s.active)),
        (
            "down",
            format!("{} ({} total)", rate(s.down_rate), bytes(s.downloaded)),
        ),
        (
            "up",
            format!("{} ({} total)", rate(s.up_rate), bytes(s.uploaded)),
        ),
        ("peers", s.peers.to_string()),
        (
            "dht nodes",
            s.dht_nodes.map_or_else(|| "off".into(), |n| n.to_string()),
        ),
        ("listen port", s.listen_port.to_string()),
        ("failed handshakes", failures),
    ])
}

fn inspect(r: &InspectReport) -> String {
    let unknown = || "unknown".to_string();
    let mut lines = vec![
        (
            "name",
            r.name_from_torrent
                .as_ref()
                .map_or_else(unknown, ToString::to_string),
        ),
        ("id", r.id.to_hex()),
        ("kind", r.kind.clone()),
        ("size", r.size.map_or_else(unknown, bytes)),
    ];
    if let (Some(len), Some(count)) = (r.piece_length, r.piece_count) {
        lines.push(("pieces", format!("{count} x {}", bytes(u64::from(len)))));
    }
    if let Some(p) = r.private {
        lines.push(("private", yes_no(p)));
    }
    if let Some(c) = &r.comment_from_torrent {
        lines.push(("comment", c.to_string()));
    }
    if let Some(c) = &r.created_by {
        lines.push(("created by", c.to_string()));
    }
    for t in &r.trackers {
        lines.push(("tracker", t.to_string()));
    }
    let mut out = key_values(&lines);
    if !r.files.is_empty() {
        out.push_str("\n\n");
        out.push_str(&table(
            &["SIZE", "PATH"],
            r.files
                .iter()
                .map(|f| vec![bytes(f.size), f.path_from_torrent.to_string()])
                .collect(),
        ));
        let total = r.file_count.map_or(0, |n| n as usize);
        if total > r.files.len() {
            out.push_str(&format!("\n... and {} more files", total - r.files.len()));
        }
    }
    out
}

// Formatting helpers

/// Left aligned columns, the last one not padded.
pub fn table(headers: &[&str], rows: Vec<Vec<String>>) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in &rows {
        for (w, cell) in widths.iter_mut().zip(row) {
            *w = (*w).max(cell.chars().count());
        }
    }
    let line = |cells: Vec<&str>| {
        let last = cells.len().saturating_sub(1);
        cells
            .iter()
            .zip(&widths)
            .enumerate()
            .map(|(i, (c, w))| {
                if i == last {
                    c.to_string()
                } else {
                    format!("{c:<w$}")
                }
            })
            .collect::<Vec<_>>()
            .join("  ")
    };
    let mut out = vec![line(headers.to_vec())];
    out.extend(
        rows.iter()
            .map(|r| line(r.iter().map(String::as_str).collect())),
    );
    out.join("\n")
}

fn key_values(lines: &[(&str, String)]) -> String {
    let width = lines.iter().map(|(k, _)| k.len()).max().unwrap_or(0) + 1;
    lines
        .iter()
        .map(|(k, v)| format!("{:<width$} {v}", format!("{k}:")))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Binary units: `1.5 MiB`.
pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// `bytes(n)/s`, or `-` for zero.
pub fn rate(n: u64) -> String {
    if n == 0 {
        "-".into()
    } else {
        format!("{}/s", bytes(n))
    }
}

fn percent(f: f64) -> String {
    format!("{:.1}%", (f * 100.0).clamp(0.0, 100.0))
}

fn duration(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs}s"),
        60..3600 => format!("{}m{:02}s", secs / 60, secs % 60),
        3600..86400 => format!("{}h{:02}m", secs / 3600, secs % 3600 / 60),
        _ => format!("{}d{:02}h", secs / 86400, secs % 86400 / 3600),
    }
}

fn priority(p: FilePriority) -> &'static str {
    match p {
        FilePriority::Skip => "skip",
        FilePriority::Normal => "normal",
        FilePriority::High => "high",
    }
}

fn yes_no(b: bool) -> String {
    if b { "yes".into() } else { "no".into() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use waypoint_core::app::model::{SwarmText, TorrentId, TorrentState};
    use waypoint_core::id::InfoHash;

    fn summary() -> TorrentSummary {
        TorrentSummary {
            id: TorrentId::from(InfoHash([0x5a; 20])),
            name_from_torrent: SwarmText::new("ubuntu\u{1b}[2J.iso"),
            state: TorrentState::Downloading,
            progress: 0.5,
            size: 3 * 1024 * 1024,
            have: 1536 * 1024,
            downloaded: 1536 * 1024,
            uploaded: 0,
            down_rate: 2048,
            up_rate: 0,
            peers: 4,
            eta_secs: Some(90),
        }
    }

    #[test]
    fn list_text() {
        let out = query(&QueryReply::Torrents(vec![summary()]));
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("ID "));
        assert!(lines[1].starts_with("5a5a5a5a  downloading  50.0%  3.0 MiB  2.0 KiB/s  -"));
        assert!(lines[1].ends_with("1m30s  ubuntu[2J.iso"));
        assert!(!out.contains('\u{1b}'));
        assert_eq!(query(&QueryReply::Torrents(vec![])), "no torrents");
    }

    #[test]
    fn list_json() {
        let out = body_json(&ReplyBody::Query(QueryReply::Torrents(vec![summary()])));
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        let t = &v["torrents"][0];
        assert_eq!(t["id"], "5a".repeat(20));
        assert_eq!(t["state"], "downloading");
        assert_eq!(t["name_from_torrent"], "ubuntu[2J.iso");
        assert_eq!(t["eta_secs"], 90);
    }

    #[test]
    fn outcomes_and_errors() {
        let id = TorrentId::from(InfoHash([1; 20]));
        assert_eq!(
            text(&ReplyBody::Command(CommandOutcome::Added(id))),
            "01".repeat(20)
        );
        assert_eq!(text(&ReplyBody::Command(CommandOutcome::Done)), "ok");
        assert_eq!(
            body_json(&ReplyBody::Command(CommandOutcome::Done)),
            "\"done\""
        );
        let v: serde_json::Value =
            serde_json::from_str(&error_json(&AppError::NotFound("x".into()))).unwrap();
        assert_eq!(v["error"]["kind"], "not_found");
        assert_eq!(v["error"]["message"], "x");
    }

    #[test]
    fn limits_text() {
        let s = Settings {
            down_limit_kib: 50,
            ..Settings::default()
        };
        assert_eq!(limits(&s), "down: 50 KiB/s\nup:   unlimited");
    }

    #[test]
    fn settings_text_shows_overrides_and_clean_paths() {
        use waypoint_core::app::model::{Encryption, Privacy};
        let s = Settings {
            privacy: Privacy::Strict,
            encryption: Encryption::Prefer,
            download_root: "/dl/sub".into(),
            ..Settings::default()
        };
        let out = settings(&s);
        assert!(out.contains("dht = true (off: strict privacy)"), "{out}");
        assert!(
            out.contains("encryption = prefer (require: strict privacy)"),
            "{out}"
        );
        assert_eq!(setting_value(&s, "listen_port"), "6881");
        if cfg!(windows) {
            assert_eq!(
                display_path(Path::new(r"C:/a/home\downloads")),
                r"C:\a\home\downloads"
            );
        } else {
            assert_eq!(display_path(Path::new("/a/home")), "/a/home");
        }
    }

    #[test]
    fn settings_text() {
        let out = settings(&Settings::default());
        assert!(out.contains("listen_port = 6881"));
        assert!(out.contains("mcp_allow_delete_data = false"));
    }

    #[test]
    fn units() {
        assert_eq!(bytes(0), "0 B");
        assert_eq!(bytes(1023), "1023 B");
        assert_eq!(bytes(1536), "1.5 KiB");
        assert_eq!(bytes(u64::MAX), "16384.0 PiB");
        assert_eq!(rate(0), "-");
        assert_eq!(duration(3661), "1h01m");
        assert_eq!(duration(90000), "1d01h");
        assert_eq!(percent(1.2), "100.0%");
    }

    fn file(index: u32, path: &str, priority: FilePriority) -> FileInfo {
        FileInfo {
            index,
            path_from_torrent: SwarmText::new(path),
            size: 2048,
            have: 1024,
            progress: 0.5,
            priority,
        }
    }

    #[test]
    fn files_text_and_json() {
        let reply = QueryReply::Files(vec![
            file(0, "dir/a.bin", FilePriority::Normal),
            file(1, "b\u{7}.bin", FilePriority::Skip),
            file(2, "c.bin", FilePriority::High),
        ]);
        let out = query(&reply);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], "#  PRIORITY  DONE   SIZE     PATH");
        assert_eq!(lines[1], "0  normal    50.0%  2.0 KiB  dir/a.bin");
        assert_eq!(lines[2], "1  skip      50.0%  2.0 KiB  b.bin");
        assert_eq!(lines[3], "2  high      50.0%  2.0 KiB  c.bin");
        let v: serde_json::Value =
            serde_json::from_str(&body_json(&ReplyBody::Query(reply))).unwrap();
        assert_eq!(v["files"][1]["priority"], "skip");
        assert_eq!(v["files"][1]["index"], 1);
        assert_eq!(v["files"][1]["path_from_torrent"], "b.bin");
        assert_eq!(query(&QueryReply::Files(vec![])), "no files yet");
    }

    #[test]
    fn detail_text_has_no_peers_reason() {
        let d = TorrentDetail {
            summary: summary(),
            save_path: "/dl/x".into(),
            piece_length: 16384,
            piece_count: 192,
            pieces_have: 96,
            private: false,
            comment_from_torrent: None,
            error: None,
            no_peers_reason: Some("no trackers answered".into()),
        };
        let out = query(&QueryReply::Torrent(Box::new(d)));
        assert!(out.contains("no peers:  no trackers answered"), "{out}");
        assert!(out.contains("pieces:    96 of 192 x 16.0 KiB"), "{out}");
    }
}
