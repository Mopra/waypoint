//! Loopback tests of the whole engine: two or three engines in one process.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use waypoint_core::app::model::{
    Encryption, LoadedSource, Settings, Snapshot, TorrentId, TorrentState, TorrentView,
};
use waypoint_core::engine::{
    Engine, EngineCommand, EngineConfig, EngineHandle, EngineOptions, FilePriority, OutTransport,
    Selection,
};
use waypoint_core::testkit::{BuiltTorrent, Rng, TorrentBuilder};
use waypoint_core::{magnet, metainfo};

static COUNTER: AtomicU32 = AtomicU32::new(0);

fn temp(name: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("wp-engine-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

struct Node {
    e: EngineHandle,
    dir: PathBuf,
}

impl Node {
    fn root(&self) -> PathBuf {
        self.dir.join("root")
    }

    fn addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.e.snapshot().stats.listen_port))
    }

    fn view(&self, id: TorrentId) -> TorrentView {
        self.e.snapshot().torrent(id).cloned().expect("torrent")
    }
}

fn settings(dir: &Path, enc: Encryption) -> Settings {
    Settings {
        download_root: dir.join("root"),
        listen_port: 0,
        dht: false,
        encryption: enc,
        bind_address: Some("127.0.0.1".parse().unwrap()),
        ..Settings::default()
    }
}

async fn start(dir: &Path, s: Settings, transport: OutTransport) -> EngineHandle {
    Engine::start_with(
        EngineConfig {
            settings: s,
            data_dir: dir.join("data"),
            config_file: None,
        },
        EngineOptions {
            transport: Some(transport),
        },
    )
    .await
    .unwrap()
}

async fn node(name: &str, enc: Encryption) -> Node {
    node_with(name, |s| s.encryption = enc, OutTransport::Tcp).await
}

async fn node_with(name: &str, f: impl FnOnce(&mut Settings), t: OutTransport) -> Node {
    let dir = temp(name);
    let mut s = settings(&dir, Encryption::Require);
    f(&mut s);
    let e = start(&dir, s, t).await;
    Node { e, dir }
}

fn torrent_files(built: &BuiltTorrent, name: &str, root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let multi = built.files.len() > 1 || built.files.first().is_some_and(|f| f.0.len() > 1);
    built
        .files
        .iter()
        .map(|(p, d)| {
            let mut path = if multi {
                root.join(name)
            } else {
                root.to_path_buf()
            };
            for c in p {
                path.push(c);
            }
            (path, d.clone())
        })
        .collect()
}

fn write_files(built: &BuiltTorrent, name: &str, root: &Path) {
    for (p, d) in torrent_files(built, name, root) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, d).unwrap();
    }
}

fn source(built: &BuiltTorrent) -> LoadedSource {
    LoadedSource::Torrent {
        meta: Box::new(metainfo::parse(&built.torrent_bytes).unwrap()),
        bytes: built.torrent_bytes.clone(),
    }
}

async fn add(n: &Node, built: &BuiltTorrent, paused: bool) -> TorrentId {
    n.e.send(EngineCommand::Add {
        source: source(built),
        subdir: None,
        paused,
    })
    .await
    .unwrap();
    TorrentId::from(built.info_hash)
}

async fn connect(n: &Node, id: TorrentId, to: &Node) {
    n.e.send(EngineCommand::AddPeers {
        id,
        peers: vec![to.addr()],
    })
    .await
    .unwrap();
}

async fn wait(n: &Node, what: &str, secs: u64, mut ok: impl FnMut(&Snapshot) -> bool) {
    let mut rx = n.e.subscribe();
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        if ok(&rx.borrow_and_update()) {
            return;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || tokio::time::timeout(left, rx.changed()).await.is_err() {
            let snap = n.e.snapshot();
            panic!("timed out waiting for {what}: {snap:#?}");
        }
    }
}

fn state(s: &Snapshot, id: TorrentId) -> Option<TorrentState> {
    s.torrent(id).map(|t| t.detail.summary.state)
}

async fn wait_state(n: &Node, id: TorrentId, st: TorrentState, secs: u64) {
    wait(n, &format!("{st:?}"), secs, |s| state(s, id) == Some(st)).await;
}

fn check_files(built: &BuiltTorrent, name: &str, root: &Path, skip: &[usize]) {
    for (i, (p, d)) in torrent_files(built, name, root).into_iter().enumerate() {
        if skip.contains(&i) {
            continue;
        }
        let got = std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        assert!(got == d, "{} differs", p.display());
    }
}

fn multi(name: &str, seed: u64, sizes: &[usize], piece: u32) -> BuiltTorrent {
    let mut rng = Rng::new(seed);
    let mut b = TorrentBuilder::new(name).piece_length(piece);
    for (i, s) in sizes.iter().enumerate() {
        let fname = format!("f{i}.bin");
        b = b.file(&["dir", &fname], rng.bytes(*s));
    }
    b.build()
}

async fn seeder(name: &str, built: &BuiltTorrent, enc: Encryption) -> (Node, TorrentId) {
    let a = node(&format!("{name}-a"), enc).await;
    write_files(built, name, &a.root());
    let id = add(&a, built, false).await;
    wait_state(&a, id, TorrentState::Seeding, 10).await;
    (a, id)
}

async fn shutdown(n: Node) {
    n.e.send(EngineCommand::Shutdown).await.unwrap();
    n.e.stopped().await;
    let _ = std::fs::remove_dir_all(&n.dir);
}

async fn transfer(enc: Encryption, transport: OutTransport) {
    let name = format!("xfer-{enc:?}-{transport:?}").to_lowercase();
    let built = multi(&name, 7, &[300_000, 1, 0, 777_777, 65_536], 64 * 1024);
    let (a, id) = seeder(&name, &built, enc).await;
    let b = node_with(&format!("{name}-b"), |s| s.encryption = enc, transport).await;
    add(&b, &built, false).await;
    connect(&b, id, &a).await;
    wait_state(&b, id, TorrentState::Seeding, 20).await;
    check_files(&built, &name, &b.root(), &[]);
    let peers = b.view(id).peers;
    if enc == Encryption::Require {
        assert!(peers.iter().all(|p| p.encrypted));
    }
    shutdown(a).await;
    shutdown(b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_engines_plaintext_prefer() {
    transfer(Encryption::Prefer, OutTransport::Tcp).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_engines_encrypted_require() {
    transfer(Encryption::Require, OutTransport::Tcp).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_engines_over_utp_only() {
    transfer(Encryption::Require, OutTransport::Utp).await;
}
