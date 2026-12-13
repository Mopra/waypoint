//! Downloads one torrent or magnet link into a directory and exits when it is
//! complete, after a full verify.
//!
//! `cargo run --release -p waypoint-core --example fetch -- <file.torrent | magnet:...> <dir> [--prefer] [--no-dht] [--tcp]`
//!
//! Encryption is `require` unless `--prefer` is given. Resume data goes to a
//! temporary directory that is removed at the end.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use waypoint_core::app::model::{Encryption, Settings, TorrentState, Transport};
use waypoint_core::app::{self, model::TorrentId};
use waypoint_core::engine::{Engine, EngineCommand, EngineConfig, EngineHandle};

fn mib(b: u64) -> f64 {
    b as f64 / (1024.0 * 1024.0)
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("fetch: {e}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flags: Vec<&str> = args
        .iter()
        .filter(|a| a.starts_with("--"))
        .map(String::as_str)
        .collect();
    let pos: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    let (Some(src), Some(dir)) = (pos.first(), pos.get(1)) else {
        return Err(
            "usage: fetch <file.torrent | magnet:...> <dir> [--prefer] [--no-dht] [--tcp]".into(),
        );
    };
    let dir = std::path::absolute(PathBuf::from(dir)).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let source = if src.starts_with("magnet:") {
        app::parse_magnet(src).map_err(|e| e.to_string())?
    } else {
        let bytes = std::fs::read(src).map_err(|e| format!("{src}: {e}"))?;
        app::parse_torrent(bytes).map_err(|e| e.to_string())?
    };
    let id = source.id();
    let data_dir = std::env::temp_dir().join(format!("wp-fetch-{}", std::process::id()));
    let settings = Settings {
        download_root: dir.clone(),
        listen_port: 0,
        encryption: if flags.contains(&"--prefer") {
            Encryption::Prefer
        } else {
            Encryption::Require
        },
        dht: !flags.contains(&"--no-dht"),
        transport: if flags.contains(&"--tcp") {
            Transport::Tcp
        } else {
            Transport::Both
        },
        ..Settings::default()
    };
    println!(
        "fetch: {} into {} (encryption {:?})",
        id,
        dir.display(),
        settings.encryption
    );
    let e = Engine::start(EngineConfig {
        settings,
        data_dir: data_dir.clone(),
        config_file: None,
    })
    .await
    .map_err(|e| e.to_string())?;
    e.send(EngineCommand::Add {
        source,
        subdir: None,
        paused: false,
    })
    .await
    .map_err(|e| e.to_string())?;
    let started = Instant::now();
    let mut downloading_since = None;
    let size = wait_complete(&e, id, &mut downloading_since).await?;
    let took = started.elapsed();
    let dl_took = downloading_since.map_or(took, |t: Instant| t.elapsed());
    println!(
        "complete: {:.1} MiB in {:.1} s ({:.1} s since metadata), average {:.2} MiB/s",
        mib(size),
        took.as_secs_f64(),
        dl_took.as_secs_f64(),
        mib(size) / dl_took.as_secs_f64().max(0.001)
    );
    println!("verifying every piece...");
    let vt = Instant::now();
    e.send(EngineCommand::Recheck(id))
        .await
        .map_err(|e| e.to_string())?;
    loop {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let snap = e.snapshot();
        let Some(t) = snap.torrent(id) else {
            return Err("torrent vanished".into());
        };
        if t.detail.summary.state != TorrentState::Checking {
            let ok = t.detail.pieces_have == t.detail.piece_count;
            println!(
                "verify {}: {}/{} pieces good in {:.1} s",
                if ok { "passed" } else { "FAILED" },
                t.detail.pieces_have,
                t.detail.piece_count,
                vt.elapsed().as_secs_f64()
            );
            break;
        }
    }
    e.send(EngineCommand::Shutdown)
        .await
        .map_err(|e| e.to_string())?;
    e.stopped().await;
    let _ = std::fs::remove_dir_all(data_dir);
    Ok(())
}

async fn wait_complete(
    e: &EngineHandle,
    id: TorrentId,
    downloading_since: &mut Option<Instant>,
) -> Result<u64, String> {
    let mut last_print = Instant::now() - Duration::from_secs(10);
    loop {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let snap = e.snapshot();
        let Some(t) = snap.torrent(id) else {
            return Err("torrent vanished".into());
        };
        let s = &t.detail.summary;
        if s.state == TorrentState::Downloading && downloading_since.is_none() {
            *downloading_since = Some(Instant::now());
        }
        if last_print.elapsed() >= Duration::from_secs(2) {
            last_print = Instant::now();
            let enc = t.peers.iter().filter(|p| p.encrypted).count();
            println!(
                "{:>11} {:5.1}%  {:7.2} MiB/s down  {:6.2} MiB/s up  peers {} ({} encrypted)  dht {}{}",
                s.state.as_str(),
                s.progress * 100.0,
                mib(s.down_rate),
                mib(s.up_rate),
                s.peers,
                enc,
                snap.stats.dht_nodes.unwrap_or(0),
                t.detail
                    .no_peers_reason
                    .as_deref()
                    .map(|r| format!("  ({r})"))
                    .unwrap_or_default()
            );
        }
        match s.state {
            TorrentState::Seeding => return Ok(s.size),
            TorrentState::Error => {
                return Err(format!(
                    "error: {}",
                    t.detail.error.as_ref().map(|e| e.as_str()).unwrap_or("?")
                ));
            }
            _ => {}
        }
    }
}
