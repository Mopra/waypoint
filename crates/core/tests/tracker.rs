//! Loopback tests for the tracker client: in test HTTP and UDP trackers.
//! One `#[ignore]` test announces to real public trackers.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bencode::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use waypoint_core::id::{InfoHash, PeerId};
use waypoint_core::limits;
use waypoint_core::net::dial::NetConfig;
use waypoint_core::net::http::{self, HttpError};
use waypoint_core::net::socks5::ProxyConfig;
use waypoint_core::tracker::client::{TrackerClient, UDP_PROXY_DISABLED};
use waypoint_core::tracker::{AnnounceRequest, Event, TrackerError, udp};

fn request() -> AnnounceRequest {
    AnnounceRequest {
        info_hash: InfoHash([0xab; 20]),
        peer_id: PeerId::ours([1; 12]),
        port: 6881,
        uploaded: 0,
        downloaded: 0,
        left: 1000,
        event: Event::Started,
        numwant: 50,
        key: 7,
    }
}

async fn client() -> TrackerClient {
    let mut c = TrackerClient::new(NetConfig::default()).await.unwrap();
    c.set_timeouts(Duration::from_secs(5), Duration::from_millis(300), 3);
    c
}

fn compact_body() -> Vec<u8> {
    bencode::encode(&Value::dict([
        ("interval", Value::from(1800)),
        ("complete", Value::from(2)),
        ("incomplete", Value::from(1)),
        (
            "peers",
            Value::from(vec![10u8, 0, 0, 1, 0x1a, 0xe1, 10, 0, 0, 2, 0x1a, 0xe2]),
        ),
    ]))
}

fn expected_peers() -> Vec<SocketAddr> {
    vec![
        "10.0.0.1:6881".parse().unwrap(),
        "10.0.0.2:6882".parse().unwrap(),
    ]
}

/// Reads one request head from the stream and returns it as text.
async fn read_head(s: &mut TcpStream) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if s.read(&mut byte).await.unwrap() == 0 {
            break;
        }
        head.push(byte[0]);
    }
    String::from_utf8(head).unwrap()
}

/// An HTTP server that answers each connection with the next canned reply,
/// recording the request heads it saw.
async fn http_server(replies: Vec<Vec<u8>>) -> (SocketAddr, Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen2 = Arc::clone(&seen);
    tokio::spawn(async move {
        for reply in replies {
            let (mut s, _) = listener.accept().await.unwrap();
            let head = read_head(&mut s).await;
            seen2.lock().unwrap().push(head);
            let _ = s.write_all(&reply).await;
            let _ = s.shutdown().await;
        }
    });
    (addr, seen)
}

fn with_length(body: &[u8]) -> Vec<u8> {
    let mut r = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    r.extend_from_slice(body);
    r
}

#[tokio::test]
async fn http_normal() {
    let (addr, seen) = http_server(vec![with_length(&compact_body())]).await;
    let c = client().await;
    let r = c
        .announce(&format!("http://{addr}/announce?passkey=p"), &request())
        .await
        .unwrap();
    assert_eq!(r.interval_secs, 1800);
    assert_eq!(r.seeders, Some(2));
    assert_eq!(r.leechers, Some(1));
    assert_eq!(r.peers, expected_peers());
    let head = seen.lock().unwrap()[0].clone();
    assert!(
        head.starts_with(&format!(
            "GET /announce?passkey=p&info_hash={}&peer_id=-WP0001-",
            "%AB".repeat(20)
        )),
        "{head}"
    );
    assert!(head.contains("&compact=1&numwant=50&key=00000007&event=started HTTP/1.1\r\n"));
    assert!(head.contains(&format!("\r\nHost: {addr}\r\n")));
    assert!(head.contains("\r\nConnection: close\r\n"));
    assert!(head.contains("\r\nAccept-Encoding: identity\r\n"));
    assert!(head.contains("\r\nUser-Agent: waypoint/0.1\r\n"));
}

#[tokio::test]
async fn http_chunked() {
    let body = compact_body();
    let (a, b) = body.split_at(10);
    let mut reply = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    reply.extend_from_slice(format!("{:x}\r\n", a.len()).as_bytes());
    reply.extend_from_slice(a);
    reply.extend_from_slice(format!("\r\n{:X};ext\r\n", b.len()).as_bytes());
    reply.extend_from_slice(b);
    reply.extend_from_slice(b"\r\n0\r\n\r\n");
    let (addr, _) = http_server(vec![reply]).await;
    let r = client()
        .await
        .announce(&format!("http://{addr}/announce"), &request())
        .await
        .unwrap();
    assert_eq!(r.peers, expected_peers());
}

#[tokio::test]
async fn http_read_until_close() {
    let mut reply = b"HTTP/1.0 200 OK\r\n\r\n".to_vec();
    reply.extend_from_slice(&compact_body());
    let (addr, _) = http_server(vec![reply]).await;
    let r = client()
        .await
        .announce(&format!("http://{addr}/a"), &request())
        .await
        .unwrap();
    assert_eq!(r.peers, expected_peers());
}

#[tokio::test]
async fn http_redirect() {
    let (addr, seen) = http_server(vec![
        b"HTTP/1.1 302 Found\r\nLocation: /real?x=1\r\nContent-Length: 0\r\n\r\n".to_vec(),
        b"HTTP/1.1 307 Temporary Redirect\r\nLocation: again\r\n\r\n".to_vec(),
        with_length(&compact_body()),
    ])
    .await;
    let r = client()
        .await
        .announce(&format!("http://{addr}/first"), &request())
        .await
        .unwrap();
    assert_eq!(r.peers, expected_peers());
    let seen = seen.lock().unwrap();
    assert!(seen[0].starts_with("GET /first?info_hash="));
    assert!(seen[1].starts_with("GET /real?x=1 "));
    assert!(seen[2].starts_with("GET /again "));
}

#[tokio::test]
async fn http_too_many_redirects() {
    let hop = b"HTTP/1.1 301 Moved\r\nLocation: /loop\r\n\r\n".to_vec();
    let (addr, _) = http_server(vec![hop; 5]).await;
    let err = http::get(&format!("http://{addr}/"), &NetConfig::default(), 1024)
        .await
        .unwrap_err();
    assert!(matches!(err, HttpError::TooManyRedirects), "{err}");
}

#[tokio::test]
async fn http_oversized_body() {
    let big = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
        limits::TRACKER_BODY_MAX + 1
    );
    let mut until_close = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    until_close.extend(std::iter::repeat_n(b'x', limits::TRACKER_BODY_MAX + 1));
    let (addr, _) = http_server(vec![big.into_bytes(), until_close]).await;
    let c = client().await;
    for _ in 0..2 {
        let err = c
            .announce(&format!("http://{addr}/a"), &request())
            .await
            .unwrap_err();
        assert_eq!(err, TrackerError::TooLarge);
    }
}

#[tokio::test]
async fn http_slow_server_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = read_head(&mut s).await;
        // Trickle a status line and then stall.
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\n").await;
        tokio::time::sleep(Duration::from_secs(30)).await;
    });
    let mut c = TrackerClient::new(NetConfig::default()).await.unwrap();
    c.set_timeouts(Duration::from_millis(400), Duration::from_millis(300), 1);
    let start = std::time::Instant::now();
    let err = c
        .announce(&format!("http://{addr}/a"), &request())
        .await
        .unwrap_err();
    assert_eq!(err, TrackerError::Timeout);
    assert!(start.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn http_failure_and_status() {
    let (addr, _) = http_server(vec![
        with_length(b"d14:failure reason11:not allowede"),
        b"HTTP/1.1 500 Oops\r\nContent-Length: 0\r\n\r\n".to_vec(),
    ])
    .await;
    let c = client().await;
    let url = format!("http://{addr}/a");
    assert_eq!(
        c.announce(&url, &request()).await,
        Err(TrackerError::Failure("not allowed".into()))
    );
    assert!(matches!(
        c.announce(&url, &request()).await,
        Err(TrackerError::Network(_))
    ));
    assert!(matches!(
        c.announce("wss://x/a", &request()).await,
        Err(TrackerError::UnsupportedUrl(_))
    ));
}

#[derive(Clone, Copy, Default)]
struct UdpBehaviour {
    drop_first: bool,
    wrong_tid_first: bool,
    error_reply: bool,
}

struct UdpStats {
    connects: AtomicUsize,
    announces: AtomicUsize,
}

const CONN_ID: u64 = 0x0102_0304_0506_0708;

/// A BEP 15 tracker on loopback.
async fn udp_tracker(b: UdpBehaviour) -> (SocketAddr, Arc<UdpStats>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let stats = Arc::new(UdpStats {
        connects: AtomicUsize::new(0),
        announces: AtomicUsize::new(0),
    });
    let stats2 = Arc::clone(&stats);
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut seen = 0usize;
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            let p = &buf[..n];
            seen += 1;
            if b.drop_first && seen == 1 {
                continue;
            }
            let tid = &p[12..16];
            let reply = if p.len() == 16 && p[..8] == udp::PROTOCOL_ID.to_be_bytes() {
                stats2.connects.fetch_add(1, Ordering::SeqCst);
                let mut r = vec![0, 0, 0, 0];
                r.extend_from_slice(tid);
                r.extend_from_slice(&CONN_ID.to_be_bytes());
                r
            } else {
                assert_eq!(p.len(), udp::ANNOUNCE_REQUEST_LEN);
                assert_eq!(&p[..8], &CONN_ID.to_be_bytes());
                assert_eq!(&p[8..12], &[0, 0, 0, 1]);
                assert_eq!(&p[16..36], &[0xab; 20]);
                assert_eq!(&p[96..98], &6881u16.to_be_bytes());
                stats2.announces.fetch_add(1, Ordering::SeqCst);
                if b.error_reply {
                    let mut r = vec![0, 0, 0, 3];
                    r.extend_from_slice(tid);
                    r.extend_from_slice(b"unregistered torrent");
                    r
                } else {
                    let mut r = vec![0, 0, 0, 1];
                    r.extend_from_slice(tid);
                    r.extend_from_slice(&900u32.to_be_bytes());
                    r.extend_from_slice(&3u32.to_be_bytes());
                    r.extend_from_slice(&4u32.to_be_bytes());
                    r.extend_from_slice(&[10, 0, 0, 1, 0x1a, 0xe1, 10, 0, 0, 2, 0x1a, 0xe2]);
                    r
                }
            };
            if b.wrong_tid_first {
                let mut wrong = reply.clone();
                wrong[7] ^= 0xff;
                socket.send_to(&wrong, from).await.unwrap();
            }
            socket.send_to(&reply, from).await.unwrap();
        }
    });
    (addr, stats)
}

#[tokio::test]
async fn udp_normal_and_connection_reuse() {
    let (addr, stats) = udp_tracker(UdpBehaviour::default()).await;
    let c = client().await;
    let url = format!("udp://{addr}/announce");
    let r = c.announce(&url, &request()).await.unwrap();
    assert_eq!(r.interval_secs, 900);
    assert_eq!(r.leechers, Some(3));
    assert_eq!(r.seeders, Some(4));
    assert_eq!(r.peers, expected_peers());
    c.announce(&url, &request()).await.unwrap();
    assert_eq!(
        stats.connects.load(Ordering::SeqCst),
        1,
        "connection id reused"
    );
    assert_eq!(stats.announces.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn udp_lost_first_packet_retries() {
    let (addr, stats) = udp_tracker(UdpBehaviour {
        drop_first: true,
        ..Default::default()
    })
    .await;
    let r = client()
        .await
        .announce(&format!("udp://{addr}"), &request())
        .await
        .unwrap();
    assert_eq!(r.peers, expected_peers());
    assert_eq!(stats.connects.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn udp_wrong_transaction_id_ignored() {
    let (addr, _) = udp_tracker(UdpBehaviour {
        wrong_tid_first: true,
        ..Default::default()
    })
    .await;
    let r = client()
        .await
        .announce(&format!("udp://{addr}"), &request())
        .await
        .unwrap();
    assert_eq!(r.peers, expected_peers());
}

#[tokio::test]
async fn udp_error_reply() {
    let (addr, _) = udp_tracker(UdpBehaviour {
        error_reply: true,
        ..Default::default()
    })
    .await;
    let err = client()
        .await
        .announce(&format!("udp://{addr}"), &request())
        .await
        .unwrap_err();
    assert_eq!(err, TrackerError::Failure("unregistered torrent".into()));
}

#[tokio::test]
async fn udp_silent_tracker_times_out() {
    // A bound socket that never answers.
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = silent.local_addr().unwrap();
    let mut c = TrackerClient::new(NetConfig::default()).await.unwrap();
    c.set_timeouts(Duration::from_secs(1), Duration::from_millis(50), 3);
    let start = std::time::Instant::now();
    let err = c
        .announce(&format!("udp://{addr}"), &request())
        .await
        .unwrap_err();
    assert_eq!(err, TrackerError::Timeout);
    // 50 + 100 + 200 ms
    assert!(start.elapsed() >= Duration::from_millis(340));
    assert!(start.elapsed() < Duration::from_secs(3));
    drop(silent);
}

/// A minimal no-auth SOCKS5 proxy for one connection: records the requested
/// target (domain name or IP) and forwards the stream to `upstream`.
async fn socks5_proxy(
    upstream: SocketAddr,
) -> (SocketAddr, tokio::sync::oneshot::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut greet = [0u8; 2];
        s.read_exact(&mut greet).await.unwrap();
        let mut methods = vec![0u8; usize::from(greet[1])];
        s.read_exact(&mut methods).await.unwrap();
        s.write_all(&[5, 0]).await.unwrap();
        let mut head = [0u8; 4];
        s.read_exact(&mut head).await.unwrap();
        let target = match head[3] {
            3 => {
                let mut len = [0u8; 1];
                s.read_exact(&mut len).await.unwrap();
                let mut name = vec![0u8; usize::from(len[0])];
                s.read_exact(&mut name).await.unwrap();
                format!("domain {}", String::from_utf8(name).unwrap())
            }
            1 => {
                let mut ip = [0u8; 4];
                s.read_exact(&mut ip).await.unwrap();
                format!("ip {}", std::net::Ipv4Addr::from(ip))
            }
            other => format!("atyp {other}"),
        };
        let mut port = [0u8; 2];
        s.read_exact(&mut port).await.unwrap();
        let _ = tx.send(format!("{target}:{}", u16::from_be_bytes(port)));
        s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut up = TcpStream::connect(upstream).await.unwrap();
        let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
    });
    (addr, rx)
}

#[tokio::test]
async fn proxy_allows_http_by_hostname_and_refuses_udp() {
    let (http_addr, seen) = http_server(vec![with_length(&compact_body())]).await;
    let (proxy_addr, target) = socks5_proxy(http_addr).await;
    let net = NetConfig {
        proxy: Some(ProxyConfig::parse(&format!("socks5://{proxy_addr}")).unwrap()),
        ..NetConfig::default()
    };
    // No UDP socket is opened up front, so construction succeeds under a proxy.
    let c = TrackerClient::new(net).await.unwrap();
    assert_eq!(c.udp_local_addr(), None);

    // A hostname that local DNS could never resolve: only the proxy sees it.
    let url = format!(
        "http://tracker.proxied.invalid:{}/announce",
        http_addr.port()
    );
    let r = c.announce(&url, &request()).await.unwrap();
    assert_eq!(r.peers, expected_peers());
    assert_eq!(
        target.await.unwrap(),
        format!("domain tracker.proxied.invalid:{}", http_addr.port())
    );
    assert!(seen.lock().unwrap()[0].contains(&format!(
        "\r\nHost: tracker.proxied.invalid:{}\r\n",
        http_addr.port()
    )));

    let err = c
        .announce("udp://127.0.0.1:6969/announce", &request())
        .await
        .unwrap_err();
    assert_eq!(err, TrackerError::Disabled(UDP_PROXY_DISABLED));
    assert!(err.to_string().contains("SOCKS5 proxy"));
    assert_eq!(c.udp_local_addr(), None);
}

/// Public UDP trackers tried alongside the fixture's own. HTTPS coverage comes
/// from fixture trackers (Ubuntu's are HTTPS). Note that
/// `https://tracker.opentrackr.org` redirects to plain HTTP, which is refused.
const PUBLIC_TRACKERS: &[&str] = &[
    "udp://tracker.opentrackr.org:1337/announce",
    "udp://open.stealth.si:80/announce",
    "udp://tracker.torrent.eu.org:451/announce",
];

/// Reads the announce URLs and info hash of a fixture torrent.
fn fixture_trackers(bytes: &[u8]) -> Option<(InfoHash, Vec<String>)> {
    let m = waypoint_core::metainfo::parse(bytes).ok()?;
    Some((
        m.info_hash,
        m.announce_tiers.into_iter().flatten().collect(),
    ))
}

/// Announces to real trackers over HTTPS and UDP for every fixture torrent.
/// Run with `cargo test -p waypoint-core --test tracker -- --ignored --nocapture`.
#[tokio::test]
#[ignore = "network"]
async fn real_trackers_return_peers() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut torrents = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for e in entries.flatten() {
            if e.path().extension().is_some_and(|x| x == "torrent")
                && let Some(t) = std::fs::read(e.path())
                    .ok()
                    .and_then(|b| fixture_trackers(&b))
            {
                torrents.push((e.path(), t));
            }
        }
    }
    if torrents.is_empty() {
        eprintln!(
            "no parsable fixture torrents in {}, skipping",
            dir.display()
        );
        return;
    }
    let mut c = TrackerClient::new(NetConfig::default()).await.unwrap();
    c.set_timeouts(Duration::from_secs(20), Duration::from_secs(4), 2);
    let mut https_ok = false;
    let mut udp_ok = false;
    for (path, (info_hash, trackers)) in torrents {
        let mut req = request();
        req.info_hash = info_hash;
        req.peer_id = PeerId::ours(*b"networktest1");
        req.left = 1;
        let mut urls: Vec<String> = Vec::new();
        for url in trackers
            .into_iter()
            .chain(PUBLIC_TRACKERS.iter().map(|s| s.to_string()))
        {
            if !urls.contains(&url) {
                urls.push(url);
            }
        }
        for url in urls {
            let is_https = url.starts_with("https://");
            let is_udp = url.starts_with("udp://");
            if !is_https && !is_udp {
                continue;
            }
            let mut stop = req.clone();
            match c.announce(&url, &req).await {
                Ok(r) => {
                    eprintln!(
                        "{}: {url}: {} peers, interval {}",
                        path.display(),
                        r.peers.len(),
                        r.interval_secs
                    );
                    if !r.peers.is_empty() {
                        https_ok |= is_https;
                        udp_ok |= is_udp;
                    }
                    stop.event = Event::Stopped;
                    let _ = c.announce(&url, &stop).await;
                }
                Err(e) => eprintln!("{}: {url}: {e}", path.display()),
            }
        }
    }
    assert!(https_ok, "no HTTPS tracker returned peers");
    assert!(udp_ok, "no UDP tracker returned peers");
}
