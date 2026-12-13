//! Loopback benchmark (PLAN 5.3): two engines in one process, generated data,
//! one seeds and one downloads. Prints MiB/s per mode.
//!
//! `cargo run --release -p waypoint-core --example swarm_bench -- [--size MiB] [--utp] [--piece KiB] [--runs N]`
//!
//! Runs true plaintext (an engine option) and MSE (`require`) over TCP, and with `--utp`
//! the same over uTP only.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use waypoint_core::app::model::{Encryption, LoadedSource, Settings, TorrentId, TorrentState};
use waypoint_core::engine::{
    Engine, EngineCommand, EngineConfig, EngineHandle, EngineOptions, OutTransport,
};
use waypoint_core::metainfo;
use waypoint_core::testkit::{BuiltTorrent, Rng, TorrentBuilder};

fn arg(args: &[String], name: &str, default: u64) -> u64 {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

async fn engine(dir: &Path, enc: Encryption, t: OutTransport, plain: bool) -> EngineHandle {
    Engine::start_with(
        EngineConfig {
            settings: Settings {
                download_root: dir.join("root"),
                listen_port: 0,
                dht: false,
                encryption: enc,
                bind_address: Some("127.0.0.1".parse().unwrap()),
                ..Settings::default()
            },
            data_dir: dir.join("data"),
            config_file: None,
        },
        EngineOptions {
            transport: Some(t),
            plaintext: plain,
        },
    )
    .await
    .expect("engine")
}

async fn wait_seeding(e: &EngineHandle, id: TorrentId) {
    loop {
        if e.snapshot()
            .torrent(id)
            .is_some_and(|t| t.detail.summary.state == TorrentState::Seeding)
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn source(b: &BuiltTorrent) -> LoadedSource {
    LoadedSource::Torrent {
        meta: Box::new(metainfo::parse(&b.torrent_bytes).unwrap()),
        bytes: b.torrent_bytes.clone(),
    }
}

async fn run(built: &BuiltTorrent, enc: Encryption, t: OutTransport, plain: bool) -> f64 {
    let base: PathBuf = std::env::temp_dir().join(format!("wp-bench-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let (da, db) = (base.join("a"), base.join("b"));
    std::fs::create_dir_all(da.join("root")).unwrap();
    std::fs::write(da.join("root").join("bench.bin"), &built.data).unwrap();
    let a = engine(&da, enc, t, plain).await;
    let b = engine(&db, enc, t, plain).await;
    let id = TorrentId::from(built.info_hash);
    a.send(EngineCommand::Add {
        source: source(built),
        subdir: None,
        paused: false,
    })
    .await
    .unwrap();
    wait_seeding(&a, id).await;
    b.send(EngineCommand::Add {
        source: source(built),
        subdir: None,
        paused: false,
    })
    .await
    .unwrap();
    let port = a.snapshot().stats.listen_port;
    let start = Instant::now();
    b.send(EngineCommand::AddPeers {
        id,
        peers: vec![SocketAddr::from(([127, 0, 0, 1], port))],
    })
    .await
    .unwrap();
    wait_seeding(&b, id).await;
    let secs = start.elapsed().as_secs_f64();
    for e in [a, b] {
        e.send(EngineCommand::Shutdown).await.unwrap();
        e.stopped().await;
    }
    let _ = std::fs::remove_dir_all(&base);
    built.data.len() as f64 / (1024.0 * 1024.0) / secs
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let size = arg(&args, "--size", 256) as usize * 1024 * 1024;
    let piece = arg(&args, "--piece", 256) as u32 * 1024;
    let utp = args.iter().any(|a| a == "--utp");
    println!("generating {} MiB ...", size / (1024 * 1024));
    let data = Rng::new(42).bytes(size);
    let built = TorrentBuilder::single("bench.bin", data)
        .piece_length(piece)
        .build();
    let runs = arg(&args, "--runs", 1);
    let mut modes = vec![
        ("tcp plaintext", OutTransport::Tcp, true),
        ("tcp mse", OutTransport::Tcp, false),
    ];
    if utp {
        modes.push(("utp plaintext", OutTransport::Utp, true));
        modes.push(("utp mse", OutTransport::Utp, false));
    }
    for (name, t, plain) in modes {
        let mut rates = Vec::new();
        for _ in 0..runs {
            rates.push(run(&built, Encryption::Require, t, plain).await);
        }
        let shown: Vec<String> = rates.iter().map(|r| format!("{r:7.1}")).collect();
        println!("{name:>14}: {} MiB/s", shown.join(" "));
    }
}
