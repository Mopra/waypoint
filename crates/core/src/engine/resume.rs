//! Edge: the files that let the session start again where it stopped.
//!
//! Under `<data dir>/torrents/`, per torrent (PLAN 3.5):
//! - `<infohash>.torrent`: the original .torrent bytes, or for a magnet whose
//!   metadata was fetched, a .torrent rebuilt from the info bytes and trackers.
//! - `<infohash>.magnet`: the magnet URI while the metadata is still missing.
//! - `<infohash>.resume`: [`ResumeData`], bencode.
//!
//! Every write goes to a temp file that is synced and then renamed over the
//! old one, so a crash leaves either the old or the new file.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use bencode::Value;

use crate::id::InfoHash;
use crate::limits::TORRENT_FILE_MAX;
use crate::storage::ResumeData;

/// Largest resume file read back.
const RESUME_READ_MAX: u64 = 16 * 1024 * 1024;
/// Largest magnet file read back.
const MAGNET_READ_MAX: u64 = 64 * 1024;

/// `<data dir>/torrents`.
pub fn torrents_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("torrents")
}

fn path(data_dir: &Path, ih: &InfoHash, ext: &str) -> PathBuf {
    torrents_dir(data_dir).join(format!("{}.{ext}", ih.to_hex()))
}

/// Writes `bytes` through a synced temp file and a rename. Blocking.
pub fn write_synced(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        // Owner only: config.json can hold the proxy password.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

async fn write_bg(path: PathBuf, bytes: Vec<u8>) -> io::Result<()> {
    tokio::task::spawn_blocking(move || write_synced(&path, &bytes))
        .await
        .map_err(io::Error::other)?
}

/// Saves the .torrent copy and removes a magnet file if one was kept.
pub async fn save_torrent(data_dir: &Path, ih: &InfoHash, bytes: Vec<u8>) -> io::Result<()> {
    write_bg(path(data_dir, ih, "torrent"), bytes).await?;
    let _ = tokio::fs::remove_file(path(data_dir, ih, "magnet")).await;
    Ok(())
}

/// Saves a magnet URI for a torrent without metadata.
pub async fn save_magnet(data_dir: &Path, ih: &InfoHash, uri: &str) -> io::Result<()> {
    write_bg(path(data_dir, ih, "magnet"), uri.as_bytes().to_vec()).await
}

/// Saves resume data.
pub async fn save_resume(data_dir: &Path, data: &ResumeData) -> io::Result<()> {
    write_bg(path(data_dir, &data.info_hash, "resume"), data.encode()).await
}

/// Removes every file kept for a torrent. Missing files are fine.
pub async fn remove(data_dir: &Path, ih: &InfoHash) {
    for ext in ["torrent", "magnet", "resume"] {
        let _ = tokio::fs::remove_file(path(data_dir, ih, ext)).await;
    }
}

/// Builds a .torrent from fetched metadata: `announce-list` (when there are
/// trackers) and the raw `info` bytes, so the info hash is kept exactly.
pub fn torrent_from_info(info_bytes: &[u8], tiers: &[Vec<String>]) -> Vec<u8> {
    let mut out = b"d".to_vec();
    let tiers: Vec<Value> = tiers
        .iter()
        .filter(|t| !t.is_empty())
        .map(|t| Value::List(t.iter().map(|u| Value::from(u.as_str())).collect()))
        .collect();
    if !tiers.is_empty() {
        out.extend_from_slice(b"13:announce-list");
        bencode::encode_into(&Value::List(tiers), &mut out);
    }
    out.extend_from_slice(b"4:info");
    out.extend_from_slice(info_bytes);
    out.push(b'e');
    out
}

/// What one saved torrent left on disk.
#[derive(Debug)]
pub enum StoredSource {
    /// The .torrent bytes.
    Torrent(Vec<u8>),
    /// A magnet URI.
    Magnet(String),
}

/// One saved torrent.
#[derive(Debug)]
pub struct Stored {
    /// Its source.
    pub source: StoredSource,
    /// Its resume data, if readable.
    pub resume: Option<ResumeData>,
}

fn read_capped(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() || meta.len() > max {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "too large"));
    }
    std::fs::read(path)
}

/// Reads every saved torrent, oldest first (by the time its file was
/// written, which is when it was added). Unreadable entries are skipped.
pub async fn load_all(data_dir: &Path) -> Vec<Stored> {
    let dir = torrents_dir(data_dir);
    tokio::task::spawn_blocking(move || load_all_blocking(&dir))
        .await
        .unwrap_or_default()
}

fn load_all_blocking(dir: &Path) -> Vec<Stored> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut found: Vec<(SystemTime, Stored)> = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        let Some(ext) = p.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        let source = match ext {
            "torrent" => read_capped(&p, TORRENT_FILE_MAX as u64)
                .ok()
                .map(StoredSource::Torrent),
            "magnet" => read_capped(&p, MAGNET_READ_MAX)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .map(StoredSource::Magnet),
            _ => None,
        };
        let Some(source) = source else { continue };
        let resume = read_capped(&p.with_extension("resume"), RESUME_READ_MAX)
            .ok()
            .and_then(|b| ResumeData::decode(&b).ok());
        let when = entry
            .metadata()
            .and_then(|m| m.created().or_else(|_| m.modified()))
            .unwrap_or(SystemTime::UNIX_EPOCH);
        found.push((when, Stored { source, resume }));
    }
    found.sort_by_key(|(t, _)| *t);
    found.into_iter().map(|(_, s)| s).collect()
}

/// Reads `dht.dat`, if present.
pub async fn load_dht(data_dir: &Path) -> Option<Vec<u8>> {
    let p = data_dir.join("dht.dat");
    tokio::task::spawn_blocking(move || read_capped(&p, RESUME_READ_MAX).ok())
        .await
        .ok()
        .flatten()
}

/// Writes `dht.dat`.
pub async fn save_dht(data_dir: &Path, bytes: Vec<u8>) -> io::Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    write_bg(data_dir.join("dht.dat"), bytes).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rebuilt_torrent_keeps_info_hash_and_trackers() {
        let built = crate::testkit::TorrentBuilder::single("x.bin", vec![7u8; 40000]).build();
        let bytes = torrent_from_info(&built.info_bytes, &[vec!["http://t.example/a".into()]]);
        let meta = crate::metainfo::parse(&bytes).unwrap();
        assert_eq!(meta.info_hash, built.info_hash);
        assert_eq!(
            meta.announce_tiers,
            vec![vec!["http://t.example/a".to_string()]]
        );
        let bare = torrent_from_info(&built.info_bytes, &[]);
        assert_eq!(
            crate::metainfo::parse(&bare).unwrap().info_hash,
            built.info_hash
        );
    }

    #[tokio::test]
    async fn save_and_load_round_trip() {
        let dir = std::env::temp_dir().join(format!("wp-resume-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ih = InfoHash([3; 20]);
        save_magnet(
            &dir,
            &ih,
            "magnet:?xt=urn:btih:0303030303030303030303030303030303030303",
        )
        .await
        .unwrap();
        let rd = ResumeData {
            info_hash: ih,
            bitfield: vec![0x80],
            piece_count: 1,
            files: vec![(5, 6)],
            uploaded: 1,
            downloaded: 2,
            paused: true,
            subdir: Some("a".into()),
            file_priorities: vec![crate::storage::FilePriority::High],
            save_path: Some("/x".into()),
            owned_files: vec![0],
        };
        save_resume(&dir, &rd).await.unwrap();
        let all = load_all(&dir).await;
        assert_eq!(all.len(), 1);
        assert!(matches!(all[0].source, StoredSource::Magnet(_)));
        assert_eq!(all[0].resume.as_ref(), Some(&rd));
        remove(&dir, &ih).await;
        assert!(load_all(&dir).await.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
