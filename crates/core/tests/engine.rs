//! Loopback tests of the whole engine: two or three engines in one process.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use waypoint_core::app::model::{
    Encryption, LoadedSource, PeerTransport, Settings, Snapshot, TorrentId, TorrentState,
    TorrentView,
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
    start_opts(dir, s, transport, false).await
}

async fn start_opts(
    dir: &Path,
    s: Settings,
    transport: OutTransport,
    plaintext: bool,
) -> EngineHandle {
    Engine::start_with(
        EngineConfig {
            settings: s,
            data_dir: dir.join("data"),
            config_file: None,
        },
        EngineOptions {
            transport: Some(transport),
            plaintext,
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
    seeder_over(name, built, enc, OutTransport::Tcp).await
}

async fn seeder_over(
    name: &str,
    built: &BuiltTorrent,
    enc: Encryption,
    transport: OutTransport,
) -> (Node, TorrentId) {
    let a = node_with(&format!("{name}-a"), |s| s.encryption = enc, transport).await;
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
    // Both ends use the transport under test, so with uTP only neither side
    // may fall back to TCP in either direction.
    let (a, id) = seeder_over(&name, &built, enc, transport).await;
    // Slow enough (about 2 s) that the connection shows in snapshots.
    a.e.send(EngineCommand::ChangeSettings(vec![
        waypoint_core::app::model::SettingChange::UpLimitKib(512),
    ]))
    .await
    .unwrap();
    let b = node_with(&format!("{name}-b"), |s| s.encryption = enc, transport).await;
    add(&b, &built, false).await;
    connect(&b, id, &a).await;
    // Every peer either side ever showed during the transfer.
    let mut peers = Vec::new();
    let mut seeder_peers = Vec::new();
    wait(&b, "seeding", 20, |s| {
        let t = s.torrent(id);
        if let Some(t) = t {
            peers.extend(t.peers.iter().cloned());
        }
        if let Some(at) = a.e.snapshot().torrent(id) {
            seeder_peers.extend(at.peers.iter().cloned());
        }
        t.is_some_and(|t| t.detail.summary.state == TorrentState::Seeding)
    })
    .await;
    check_files(&built, &name, &b.root(), &[]);
    assert!(!peers.is_empty(), "never saw the peer");
    if enc == Encryption::Require {
        assert!(peers.iter().all(|p| p.encrypted));
    }
    let want = if transport == OutTransport::Utp {
        PeerTransport::Utp
    } else {
        PeerTransport::Tcp
    };
    for (side, list) in [("downloader", &peers), ("seeder", &seeder_peers)] {
        for p in list.iter() {
            assert_eq!(
                p.transport,
                want,
                "the {side} had a {:?} peer ({} connection) under {transport:?}: {p:?}",
                p.transport,
                if p.flags.incoming {
                    "incoming"
                } else {
                    "outgoing"
                }
            );
        }
    }
    // Both are seeds now: neither dials the other again.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(a.view(id).peers.is_empty(), "{:?}", a.view(id).peers);
    assert!(b.view(id).peers.is_empty(), "{:?}", b.view(id).peers);
    shutdown(a).await;
    shutdown(b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_engines_prefer() {
    transfer(Encryption::Prefer, OutTransport::Tcp).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prefer_seeder_accepts_a_plaintext_peer() {
    let built = multi("plainpeer", 8, &[400_000], 32 * 1024);
    let (a, id) = seeder("plainpeer", &built, Encryption::Prefer).await;
    // Slow enough that the connection shows in a snapshot before both are seeds.
    a.e.send(EngineCommand::ChangeSettings(vec![
        waypoint_core::app::model::SettingChange::UpLimitKib(128),
    ]))
    .await
    .unwrap();
    let dir = temp("plainpeer-b");
    let e = start_opts(
        &dir,
        settings(&dir, Encryption::Prefer),
        OutTransport::Tcp,
        true,
    )
    .await;
    let b = Node { e, dir };
    add(&b, &built, false).await;
    connect(&b, id, &a).await;
    wait(&b, "a plaintext peer", 10, |s| {
        s.torrent(id).is_some_and(|t| !t.peers.is_empty())
    })
    .await;
    assert!(b.view(id).peers.iter().all(|p| !p.encrypted));
    wait_state(&b, id, TorrentState::Seeding, 20).await;
    check_files(&built, "plainpeer", &b.root(), &[]);
    shutdown(a).await;
    shutdown(b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_engines_encrypted_require() {
    transfer(Encryption::Require, OutTransport::Tcp).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_engines_over_utp_only() {
    transfer(Encryption::Require, OutTransport::Utp).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn require_drops_plaintext_inbound() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let built = multi("plain", 3, &[50_000], 16 * 1024);
    let (a, _) = seeder("plain", &built, Encryption::Require).await;
    let mut s = tokio::net::TcpStream::connect(a.addr()).await.unwrap();
    let mut hs = vec![19u8];
    hs.extend_from_slice(b"BitTorrent protocol");
    hs.extend_from_slice(&[0; 8]);
    hs.extend_from_slice(built.info_hash.as_bytes());
    hs.extend_from_slice(b"-XX0001-abcdefghijkl");
    s.write_all(&hs).await.unwrap();
    let mut buf = [0u8; 68];
    let r = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
        .await
        .expect("closed in time");
    assert!(matches!(r, Ok(0) | Err(_)), "got a reply: {r:?}");
    shutdown(a).await;
}

/// A fake peer on `[::1]` (another IP than the good seeder on 127.0.0.1, so
/// banning by IP is meaningful on every OS) that speaks plaintext and answers
/// every request with garbage. Returns its address and a counter of served
/// blocks, or `None` when the host has no IPv6 loopback.
async fn corrupt_peer(built: &BuiltTorrent) -> Option<(SocketAddr, std::sync::Arc<AtomicU32>)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("[::1]:0").await.ok()?;
    let addr = l.local_addr().unwrap();
    let served = std::sync::Arc::new(AtomicU32::new(0));
    let ih = built.info_hash;
    let pieces = built.pieces.len();
    let counter = served.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let counter = counter.clone();
            tokio::spawn(async move {
                let mut hs = [0u8; 68];
                if s.read_exact(&mut hs).await.is_err() || hs[0] != 19 {
                    return;
                }
                let mut out = hs.to_vec();
                out[28..48].copy_from_slice(ih.as_bytes());
                out[48..68].copy_from_slice(b"-XX0001-corruptpeer!");
                out[20..28].copy_from_slice(&[0; 8]);
                let bf_len = pieces.div_ceil(8);
                let mut bf = vec![0xffu8; bf_len];
                let spare = bf_len * 8 - pieces;
                if spare > 0 {
                    *bf.last_mut().unwrap() = 0xff << spare;
                }
                out.extend_from_slice(&(bf_len as u32 + 1).to_be_bytes());
                out.push(5);
                out.extend_from_slice(&bf);
                out.extend_from_slice(&[0, 0, 0, 1, 1]);
                if s.write_all(&out).await.is_err() {
                    return;
                }
                loop {
                    let mut len = [0u8; 4];
                    if s.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let len = u32::from_be_bytes(len) as usize;
                    let mut body = vec![0u8; len];
                    if s.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    if len == 13 && body[0] == 6 {
                        let index = &body[1..5];
                        let begin = &body[5..9];
                        let n = u32::from_be_bytes(body[9..13].try_into().unwrap());
                        let mut msg = (n + 9).to_be_bytes().to_vec();
                        msg.push(7);
                        msg.extend_from_slice(index);
                        msg.extend_from_slice(begin);
                        msg.extend(std::iter::repeat_n(0xAAu8, n as usize));
                        counter.fetch_add(1, Ordering::Relaxed);
                        if s.write_all(&msg).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    Some((addr, served))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn corrupt_peer_is_banned_and_download_completes() {
    let built = multi("corrupt", 11, &[400_000], 16 * 1024);
    let Some((fake, served)) = corrupt_peer(&built).await else {
        eprintln!("skipped: this host has no IPv6 loopback for the fake peer");
        return;
    };
    // B talks to the fake first, alone, so it gets bad pieces before the good
    // seeder joins. No bind address, so B reaches both [::1] and 127.0.0.1.
    let b = node_with(
        "corrupt-b",
        |s| {
            s.encryption = Encryption::Prefer;
            s.bind_address = None;
        },
        OutTransport::Tcp,
    )
    .await;
    let id = add(&b, &built, false).await;
    b.e.send(EngineCommand::AddPeers {
        id,
        peers: vec![fake],
    })
    .await
    .unwrap();
    wait(&b, "the fake peer to serve and be dropped", 15, |s| {
        served.load(Ordering::Relaxed) >= 3
            && s.torrent(id)
                .is_some_and(|t| t.peers.iter().all(|p| p.addr != fake))
    })
    .await;
    let (a, _) = seeder("corrupt", &built, Encryption::Prefer).await;
    connect(&b, id, &a).await;
    wait_state(&b, id, TorrentState::Seeding, 20).await;
    check_files(&built, "corrupt", &b.root(), &[]);
    let after = served.load(Ordering::Relaxed);
    // Banned: offered again explicitly, the fake is not used.
    b.e.send(EngineCommand::AddPeers {
        id,
        peers: vec![fake],
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(served.load(Ordering::Relaxed), after);
    assert!(b.view(id).peers.iter().all(|p| p.addr != fake));
    shutdown(a).await;
    shutdown(b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn magnet_fetches_metadata_then_downloads() {
    let built = multi("magnet", 5, &[120_000, 90_000], 32 * 1024);
    let (a, id) = seeder("magnet", &built, Encryption::Require).await;
    let b = node("magnet-b", Encryption::Require).await;
    let uri = format!(
        "magnet:?xt=urn:btih:{}&dn=magnet&x.pe={}",
        built.info_hash.to_hex(),
        a.addr()
    );
    b.e.send(EngineCommand::Add {
        source: LoadedSource::Magnet(magnet::parse(&uri).unwrap()),
        subdir: None,
        paused: false,
    })
    .await
    .unwrap();
    assert_eq!(
        state(&b.e.snapshot(), id),
        Some(TorrentState::FetchingMetadata)
    );
    wait_state(&b, id, TorrentState::Seeding, 20).await;
    check_files(&built, "magnet", &b.root(), &[]);
    assert_eq!(b.view(id).files.len(), 2);
    shutdown(a).await;
    shutdown(b).await;
}

async fn pex_case(name: &str, private: bool) -> bool {
    let mut rng = Rng::new(9);
    let built = TorrentBuilder::new(name)
        .piece_length(16 * 1024)
        .file(&["a.bin"], rng.bytes(200_000))
        .file(&["b.bin"], rng.bytes(10_000))
        .private(private)
        .build();
    let (a, id) = seeder(name, &built, Encryption::Require).await;
    // Slow A down so B is still downloading (and connected to A) when C arrives.
    a.e.send(EngineCommand::ChangeSettings(vec![
        waypoint_core::app::model::SettingChange::UpLimitKib(32),
    ]))
    .await
    .unwrap();
    let b = node(&format!("{name}-b"), Encryption::Require).await;
    let c = node(&format!("{name}-c"), Encryption::Require).await;
    add(&b, &built, true).await;
    add(&c, &built, false).await;
    b.e.send(EngineCommand::Resume(Selection::All))
        .await
        .unwrap();
    connect(&b, id, &a).await;
    wait(&b, "B connected to A", 10, |s| {
        s.torrent(id).is_some_and(|t| !t.peers.is_empty())
    })
    .await;
    connect(&c, id, &b).await;
    let b_addr = b.addr();
    wait(&c, "C connected to B", 10, |s| {
        s.torrent(id)
            .is_some_and(|t| t.peers.iter().any(|p| p.addr == b_addr))
    })
    .await;
    let a_addr = a.addr();
    let deadline = Instant::now() + Duration::from_secs(if private { 4 } else { 15 });
    let mut found = false;
    while Instant::now() < deadline {
        if c.view(id).peers.iter().any(|p| p.addr == a_addr) {
            found = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    shutdown(a).await;
    shutdown(b).await;
    shutdown(c).await;
    found
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn third_engine_learns_seeder_through_pex() {
    assert!(pex_case("pex", false).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_torrent_sends_no_pex() {
    assert!(!pex_case("private", true).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn skipped_file_is_not_created_and_unskip_completes_it() {
    let built = multi("select", 21, &[100_000, 200_000, 100_000], 32 * 1024);
    let (a, id) = seeder("select", &built, Encryption::Require).await;
    let b = node("select-b", Encryption::Require).await;
    add(&b, &built, true).await;
    b.e.send(EngineCommand::SetFilePriorities {
        id,
        files: vec![(1, FilePriority::Skip)],
    })
    .await
    .unwrap();
    assert_eq!(b.view(id).files[1].priority, FilePriority::Skip);
    b.e.send(EngineCommand::Resume(Selection::One(id)))
        .await
        .unwrap();
    connect(&b, id, &a).await;
    wait_state(&b, id, TorrentState::Seeding, 20).await;
    let paths = torrent_files(&built, "select", &b.root());
    assert!(!paths[1].0.exists(), "skipped file was created");
    check_files(&built, "select", &b.root(), &[1]);
    b.e.send(EngineCommand::SetFilePriorities {
        id,
        files: vec![(1, FilePriority::Normal)],
    })
    .await
    .unwrap();
    assert_eq!(state(&b.e.snapshot(), id), Some(TorrentState::Downloading));
    connect(&b, id, &a).await;
    wait_state(&b, id, TorrentState::Seeding, 20).await;
    check_files(&built, "select", &b.root(), &[]);
    shutdown(a).await;
    shutdown(b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_resumes_without_rehashing() {
    let built = multi("restart", 31, &[1_500_000], 16 * 1024);
    let (a, id) = seeder("restart", &built, Encryption::Require).await;
    a.e.send(EngineCommand::ChangeSettings(vec![
        waypoint_core::app::model::SettingChange::UpLimitKib(400),
    ]))
    .await
    .unwrap();
    let dir = temp("restart-b");
    let b = start(&dir, settings(&dir, Encryption::Require), OutTransport::Tcp).await;
    let b = Node { e: b, dir };
    add(&b, &built, false).await;
    connect(&b, id, &a).await;
    wait(&b, "some pieces", 15, |s| {
        s.torrent(id).is_some_and(|t| t.detail.pieces_have >= 20)
    })
    .await;
    b.e.send(EngineCommand::Shutdown).await.unwrap();
    b.e.stopped().await;
    let saved = b.e.snapshot().torrent(id).map(|t| t.detail.pieces_have);
    let b2 = start(
        &b.dir,
        settings(&b.dir, Encryption::Require),
        OutTransport::Tcp,
    )
    .await;
    let first = b2.snapshot().torrent(id).cloned().expect("loaded");
    assert_ne!(first.detail.summary.state, TorrentState::Checking);
    assert!(
        Some(first.detail.pieces_have) >= saved,
        "{first:?} vs {saved:?}"
    );
    assert!(first.detail.pieces_have > 0);
    let b2 = Node { e: b2, dir: b.dir };
    a.e.send(EngineCommand::ChangeSettings(vec![
        waypoint_core::app::model::SettingChange::UpLimitKib(0),
    ]))
    .await
    .unwrap();
    connect(&b2, id, &a).await;
    wait_state(&b2, id, TorrentState::Seeding, 20).await;
    check_files(&built, "restart", &b2.root(), &[]);
    shutdown(a).await;
    shutdown(b2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upload_cap_holds() {
    let cap_kib = 512u64;
    let built = multi("cap", 41, &[3 * 1024 * 1024], 32 * 1024);
    let (a, id) = seeder("cap", &built, Encryption::Prefer).await;
    a.e.send(EngineCommand::ChangeSettings(vec![
        waypoint_core::app::model::SettingChange::UpLimitKib(cap_kib as u32),
    ]))
    .await
    .unwrap();
    let b = node("cap-b", Encryption::Prefer).await;
    add(&b, &built, false).await;
    connect(&b, id, &a).await;
    wait(&b, "1 MiB", 15, |s| {
        s.torrent(id)
            .is_some_and(|t| t.detail.summary.have >= 1024 * 1024)
    })
    .await;
    let t0 = Instant::now();
    let have0 = b.view(id).detail.summary.have;
    wait_state(&b, id, TorrentState::Seeding, 20).await;
    let secs = t0.elapsed().as_secs_f64();
    let rate = (built.data.len() as u64 - have0) as f64 / secs / 1024.0;
    let cap = cap_kib as f64;
    assert!(
        (rate - cap).abs() <= cap * 0.15,
        "rate {rate:.0} KiB/s, cap {cap} KiB/s"
    );
    shutdown(a).await;
    shutdown(b).await;
}

/// A fake peer on `[::1]` that offers metadata of `size` bytes and answers
/// every ut_metadata request with garbage. Counts the requests it received
/// and the ones it answered.
async fn metadata_liar(
    ih: waypoint_core::id::InfoHash,
    size: usize,
) -> Option<(
    SocketAddr,
    std::sync::Arc<AtomicU32>,
    std::sync::Arc<AtomicU32>,
)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("[::1]:0").await.ok()?;
    let addr = l.local_addr().unwrap();
    let served = std::sync::Arc::new(AtomicU32::new(0));
    let asked_total = std::sync::Arc::new(AtomicU32::new(0));
    let counter = served.clone();
    let asked_all = asked_total.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let counter = counter.clone();
            let asked = asked_all.clone();
            tokio::spawn(async move {
                let mut hs = [0u8; 68];
                if s.read_exact(&mut hs).await.is_err() || hs[0] != 19 {
                    return;
                }
                let mut out = hs.to_vec();
                out[20..28].copy_from_slice(&[0, 0, 0, 0, 0, 0x10, 0, 0]);
                out[28..48].copy_from_slice(ih.as_bytes());
                out[48..68].copy_from_slice(b"-XX0001-metadataliar");
                let ext = format!("d1:md11:ut_metadatai3ee13:metadata_sizei{size}ee");
                out.extend_from_slice(&(ext.len() as u32 + 2).to_be_bytes());
                out.extend_from_slice(&[20, 0]);
                out.extend_from_slice(ext.as_bytes());
                if s.write_all(&out).await.is_err() {
                    return;
                }
                loop {
                    let mut len = [0u8; 4];
                    if s.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
                    if s.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    // Extended message for our ut_metadata id 3: a request.
                    if body.len() > 2 && body[0] == 20 && body[1] == 3 {
                        let text = String::from_utf8_lossy(&body[2..]).into_owned();
                        let piece: usize = text
                            .split("5:piecei")
                            .nth(1)
                            .and_then(|r| r.split('e').next())
                            .and_then(|n| n.parse().ok())
                            .unwrap_or(0);
                        let len = size.saturating_sub(piece * 16384).min(16384);
                        asked.fetch_add(1, Ordering::Relaxed);
                        // Answer a little late, so the honest seeder takes
                        // part in the same round.
                        tokio::time::sleep(Duration::from_millis(400)).await;
                        let head = format!("d8:msg_typei1e5:piecei{piece}e10:total_sizei{size}ee");
                        let mut msg = ((head.len() + len + 2) as u32).to_be_bytes().to_vec();
                        msg.extend_from_slice(&[20, 1]);
                        msg.extend_from_slice(head.as_bytes());
                        msg.extend(std::iter::repeat_n(0x5Au8, len));
                        counter.fetch_add(1, Ordering::Relaxed);
                        if s.write_all(&msg).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    Some((addr, served, asked_total))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metadata_liar_does_not_stall_a_magnet() {
    // Long file names make the info dictionary span several metadata pieces,
    // so the liar and the honest seeder share a round.
    let mut rng = Rng::new(13);
    let mut tb = TorrentBuilder::new("liar").piece_length(16 * 1024);
    for i in 0..120 {
        let name = format!("{i:03}-{}.bin", "x".repeat(200));
        tb = tb.file(&[&name], rng.bytes(500));
    }
    let built = tb.build();
    let size = built.info_bytes.len();
    assert!(size > 16 * 1024, "{size}");
    let Some((liar, served, asked)) = metadata_liar(built.info_hash, size).await else {
        eprintln!("skipped: this host has no IPv6 loopback for the fake peer");
        return;
    };
    let (a, id) = seeder("liar", &built, Encryption::Prefer).await;
    let b = node_with(
        "liar-b",
        |s| {
            s.encryption = Encryption::Prefer;
            s.bind_address = None;
        },
        OutTransport::Tcp,
    )
    .await;
    let uri = format!(
        "magnet:?xt=urn:btih:{}&x.pe={liar}",
        built.info_hash.to_hex()
    );
    b.e.send(EngineCommand::Add {
        source: LoadedSource::Magnet(magnet::parse(&uri).unwrap()),
        subdir: None,
        paused: false,
    })
    .await
    .unwrap();
    // The liar is asked first; its answer comes 400 ms later, after the
    // honest seeder joined and was asked for the other piece, so one round
    // mixes both.
    let deadline = Instant::now() + Duration::from_secs(10);
    while asked.load(Ordering::Relaxed) == 0 {
        assert!(Instant::now() < deadline, "the liar was never asked");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    connect(&b, id, &a).await;
    wait_state(&b, id, TorrentState::Seeding, 20).await;
    check_files(&built, "liar", &b.root(), &[]);
    assert!(
        served.load(Ordering::Relaxed) > 0,
        "the liar was never asked"
    );
    assert!(b.view(id).peers.iter().all(|p| p.addr != liar));
    shutdown(a).await;
    shutdown(b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resume_clears_an_error_and_retries() {
    let built = multi("blocked", 17, &[50_000, 20_000], 16 * 1024);
    let b = node("blocked", Encryption::Require).await;
    // A plain file where the torrent's folder must go: opening storage fails.
    std::fs::create_dir_all(b.root()).unwrap();
    let blocker = b.root().join("blocked");
    std::fs::write(&blocker, b"in the way").unwrap();
    let id = add(&b, &built, false).await;
    assert_eq!(state(&b.e.snapshot(), id), Some(TorrentState::Error));
    assert!(b.view(id).detail.error.is_some());
    std::fs::remove_file(&blocker).unwrap();
    b.e.send(EngineCommand::Resume(Selection::One(id)))
        .await
        .unwrap();
    let view = b.view(id);
    assert_eq!(view.detail.summary.state, TorrentState::Downloading);
    assert!(view.detail.error.is_none());
    assert!(torrent_files(&built, "blocked", &b.root())[0].0.exists());
    shutdown(b).await;
}

/// A tiny HTTP tracker on loopback: records each announce's `event` and
/// `port`, answers with no peers.
async fn http_tracker() -> (String, std::sync::Arc<std::sync::Mutex<Vec<(String, u16)>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/announce", l.local_addr().unwrap());
    let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = log.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut got = 0;
                while !buf[..got].windows(4).any(|w| w == b"\r\n\r\n") && got < buf.len() {
                    match s.read(&mut buf[got..]).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got += n,
                    }
                }
                let head = String::from_utf8_lossy(&buf[..got]).into_owned();
                let query = head.split_whitespace().nth(1).unwrap_or("").to_string();
                let param = |k: &str| {
                    query
                        .split(['?', '&'])
                        .find_map(|kv| kv.strip_prefix(&format!("{k}=")))
                        .unwrap_or("")
                        .to_string()
                };
                let port = param("port").parse().unwrap_or(0);
                seen.lock().unwrap().push((param("event"), port));
                let body = b"d8:intervali1800e5:peers0:e";
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(reply.as_bytes()).await;
                let _ = s.write_all(body).await;
            });
        }
    });
    (url, log)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tracker_hears_started_completed_and_stopped() {
    let (url, log) = http_tracker().await;
    let mut rng = Rng::new(19);
    let built = TorrentBuilder::new("announced")
        .piece_length(16 * 1024)
        .file(&["a.bin"], rng.bytes(120_000))
        .file(&["b.bin"], rng.bytes(3_000))
        .announce(&url)
        .build();
    let (a, id) = seeder("announced", &built, Encryption::Require).await;
    let b = node("announced-b", Encryption::Require).await;
    add(&b, &built, false).await;
    let b_port = b.addr().port();
    connect(&b, id, &a).await;
    wait_state(&b, id, TorrentState::Seeding, 20).await;
    let has = |event: &str| {
        log.lock()
            .unwrap()
            .iter()
            .any(|(e, p)| e == event && *p == b_port)
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while !(has("started") && has("completed")) {
        assert!(Instant::now() < deadline, "{:?}", log.lock().unwrap());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let tracker = &b.view(id).trackers[0];
    assert_eq!(tracker.status, "ok");
    shutdown(b).await;
    assert!(has("stopped"), "{:?}", log.lock().unwrap());
    shutdown(a).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_torrents_never_share_files() {
    // Same name and paths, other content: another info hash, the same files.
    let first = multi("shared", 23, &[40_000, 10_000], 16 * 1024);
    let second = multi("shared", 24, &[40_000, 10_000], 16 * 1024);
    assert_ne!(first.info_hash, second.info_hash);
    let b = node("shared", Encryption::Require).await;
    let one = add(&b, &first, false).await;
    let two = add(&b, &second, false).await;
    assert_eq!(state(&b.e.snapshot(), one), Some(TorrentState::Downloading));
    assert_eq!(state(&b.e.snapshot(), two), Some(TorrentState::Error));
    let err = b.view(two).detail.error.unwrap();
    assert!(err.as_str().contains("overlap"), "{err}");
    // Once the first is gone, the second may have the place.
    b.e.send(EngineCommand::Remove {
        id: one,
        delete_data: true,
    })
    .await
    .unwrap();
    b.e.send(EngineCommand::Resume(Selection::One(two)))
        .await
        .unwrap();
    assert_eq!(state(&b.e.snapshot(), two), Some(TorrentState::Downloading));
    shutdown(b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unusable_bind_device_says_why_and_connects_nothing() {
    // A missing device on Linux, unsupported elsewhere: either way the engine
    // starts, listens on nothing, and every torrent says why.
    let b = node_with(
        "nodevice",
        |s| s.bind_device = Some("wp-no-such0".into()),
        OutTransport::Tcp,
    )
    .await;
    assert_eq!(b.e.snapshot().stats.listen_port, 0);
    let built = multi("nodevice", 29, &[40_000], 16 * 1024);
    let id = add(&b, &built, false).await;
    let reason = b.view(id).detail.no_peers_reason.unwrap_or_default();
    assert!(reason.contains("network unusable"), "{reason}");
    assert!(
        reason.contains("wp-no-such0") || reason.contains("only supported on Linux"),
        "{reason}"
    );
    shutdown(b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strict_mode_lists_skipped_trackers_with_the_reason() {
    let mut rng = Rng::new(31);
    let built = TorrentBuilder::new("strict")
        .piece_length(16 * 1024)
        .file(&["a.bin"], rng.bytes(20_000))
        .file(&["b.bin"], rng.bytes(1_000))
        .announce("http://tracker.invalid/announce")
        .build();
    let b = node_with(
        "strict",
        |s| s.privacy = waypoint_core::app::model::Privacy::Strict,
        OutTransport::Tcp,
    )
    .await;
    let id = add(&b, &built, false).await;
    let view = b.view(id);
    assert_eq!(view.trackers.len(), 1, "{:?}", view.trackers);
    let t = &view.trackers[0];
    assert_eq!(t.status, "skipped");
    let why = t
        .message_from_tracker
        .as_ref()
        .unwrap()
        .as_str()
        .to_string();
    assert!(why.contains("strict privacy"), "{why}");
    let reason = view.detail.no_peers_reason.unwrap_or_default();
    assert!(
        reason.contains("1 tracker skipped by strict mode"),
        "{reason}"
    );
    shutdown(b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lone_seed_only_hints_at_reachability() {
    let built = multi("lone", 37, &[30_000], 16 * 1024);
    let (a, id) = seeder("lone", &built, Encryption::Require).await;
    let reason = a.view(id).detail.no_peers_reason.unwrap_or_default();
    assert!(
        reason.starts_with("no incoming connections yet"),
        "{reason}"
    );
    assert!(!reason.contains("failed"), "{reason}");
    shutdown(a).await;
}
