//! Daemon start with many torrents and valid resume data (PLAN 5.2): time
//! until `Engine::start` returns, time until every torrent is seeding, pieces
//! hashed on the way (should be none), and memory once idle.
//!
//! `cargo run --release -p waypoint-core --example startup_bench -- [--torrents N] [--mib M]`

use std::path::Path;
use std::time::{Duration, Instant};

use waypoint_core::app::model::{LoadedSource, Settings, TorrentState};
use waypoint_core::engine::{Engine, EngineCommand, EngineConfig, EngineHandle};
use waypoint_core::metainfo;
use waypoint_core::testkit::{Rng, TorrentBuilder};

fn arg(args: &[String], name: &str, default: u64) -> u64 {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

async fn start(dir: &Path) -> EngineHandle {
    Engine::start(EngineConfig {
        settings: Settings {
            download_root: dir.join("root"),
            listen_port: 0,
            dht: false,
            bind_address: Some("127.0.0.1".parse().unwrap()),
            ..Settings::default()
        },
        data_dir: dir.join("data"),
        config_file: None,
    })
    .await
    .expect("engine")
}

fn all_seeding(e: &EngineHandle, n: usize) -> bool {
    let s = e.snapshot();
    s.torrents.len() == n
        && s.torrents
            .iter()
            .all(|t| t.detail.summary.state == TorrentState::Seeding)
}

/// Working set of this process in KiB, from `tasklist` (Windows) or `/proc` (Linux).
fn resident_kib() -> Option<u64> {
    let pid = std::process::id();
    if cfg!(windows) {
        let out = std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        let field = text.split("\",\"").last()?;
        let digits: String = field.chars().filter(char::is_ascii_digit).collect();
        digits.parse().ok()
    } else {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        let line = status.lines().find(|l| l.starts_with("VmRSS:"))?;
        line.split_whitespace().nth(1)?.parse().ok()
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let n = arg(&args, "--torrents", 100) as usize;
    let mib = arg(&args, "--mib", 4) as usize;
    let dir = std::env::temp_dir().join(format!("wp-startup-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let root = dir.join("root");
    std::fs::create_dir_all(&root).unwrap();
    println!("preparing {n} torrents of {mib} MiB ...");
    let mut rng = Rng::new(1);
    let mut sources = Vec::new();
    for i in 0..n {
        let name = format!("t{i:03}.bin");
        let built = TorrentBuilder::single(&name, rng.bytes(mib * 1024 * 1024))
            .piece_length(256 * 1024)
            .build();
        std::fs::write(root.join(&name), &built.data).unwrap();
        sources.push(LoadedSource::Torrent {
            meta: Box::new(metainfo::parse(&built.torrent_bytes).unwrap()),
            bytes: built.torrent_bytes,
        });
    }
    let e = start(&dir).await;
    for source in sources {
        e.send(EngineCommand::Add {
            source,
            subdir: None,
            paused: false,
        })
        .await
        .unwrap();
    }
    while !all_seeding(&e, n) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    e.send(EngineCommand::Shutdown).await.unwrap();
    e.stopped().await;
    println!("first run hashed everything and saved resume data");

    let t0 = Instant::now();
    let e = start(&dir).await;
    let started = t0.elapsed();
    let mut saw_checking = false;
    while !all_seeding(&e, n) {
        saw_checking |= e
            .snapshot()
            .torrents
            .iter()
            .any(|t| t.detail.summary.state == TorrentState::Checking);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let ready = t0.elapsed();
    println!(
        "restart with {n} torrents: start returned in {:.0} ms, all seeding in {:.0} ms, rehash seen: {}",
        started.as_secs_f64() * 1000.0,
        ready.as_secs_f64() * 1000.0,
        if saw_checking { "yes" } else { "no" }
    );
    tokio::time::sleep(Duration::from_secs(5)).await;
    match resident_kib() {
        Some(k) => println!(
            "idle resident memory after 5 s: {:.1} MiB",
            k as f64 / 1024.0
        ),
        None => println!("idle resident memory: unknown"),
    }
    e.send(EngineCommand::Shutdown).await.unwrap();
    e.stopped().await;
    let _ = std::fs::remove_dir_all(&dir);
}
