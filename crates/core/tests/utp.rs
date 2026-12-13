//! uTP over real UDP sockets on loopback: bulk transfer, a lossy relay, many
//! streams on one socket, connect timeouts and an ignored throughput benchmark.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::timeout;
use waypoint_core::testkit::Rng;
use waypoint_core::utp::socket::{UtpSocket, UtpStream};

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn data(seed: u64, len: usize) -> Vec<u8> {
    Rng::new(seed).bytes(len)
}

/// Write `out` and shut down while reading the peer's bytes until EOF.
async fn exchange(stream: UtpStream, out: Vec<u8>) -> Vec<u8> {
    let (mut r, mut w) = tokio::io::split(stream);
    let writer = tokio::spawn(async move {
        for chunk in out.chunks(37_000) {
            w.write_all(chunk).await.unwrap();
        }
        w.shutdown().await.unwrap();
        w
    });
    let mut got = Vec::new();
    r.read_to_end(&mut got).await.unwrap();
    let _w = writer.await.unwrap();
    got
}

async fn pair(
    server: &UtpSocket,
    client: &UtpSocket,
    target: SocketAddr,
) -> (UtpStream, UtpStream) {
    let (c, s) = tokio::join!(client.connect(target), server.accept());
    let (s, from) = s.unwrap();
    assert_eq!(from, client.local_addr().unwrap());
    (c.unwrap(), s)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loopback_8_mib_both_directions() {
    let server = UtpSocket::bind(loopback()).await.unwrap();
    let client = UtpSocket::bind(loopback()).await.unwrap();
    let (c, s) = pair(&server, &client, server.local_addr().unwrap()).await;
    let up = data(1, 8 << 20);
    let down = data(2, 8 << 20);
    let start = Instant::now();
    let (got_by_server, got_by_client) = timeout(Duration::from_secs(180), async {
        tokio::join!(exchange(s, down.clone()), exchange(c, up.clone()))
    })
    .await
    .expect("transfer timed out");
    eprintln!("16 MiB total in {:?}", start.elapsed());
    assert!(got_by_server == up, "upload corrupted");
    assert!(got_by_client == down, "download corrupted");
}

/// Forwards datagrams between a client (whoever talks first) and `server`,
/// dropping and reordering some, from a seeded generator.
async fn lossy_relay(server: SocketAddr, seed: u64, drop_pct: u64, reorder_pct: u64) -> SocketAddr {
    let sock = Arc::new(UdpSocket::bind(loopback()).await.unwrap());
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut rng = Rng::new(seed);
        let mut client: Option<SocketAddr> = None;
        let mut held: Option<(Vec<u8>, SocketAddr)> = None;
        let mut buf = vec![0u8; 65_536];
        loop {
            let r = timeout(Duration::from_millis(5), sock.recv_from(&mut buf)).await;
            let (n, from) = match r {
                Ok(Ok(v)) => v,
                Ok(Err(_)) => continue,
                Err(_) => {
                    if let Some((p, to)) = held.take() {
                        let _ = sock.send_to(&p, to).await;
                    }
                    continue;
                }
            };
            let to = if from == server {
                match client {
                    Some(c) => c,
                    None => continue,
                }
            } else {
                client = Some(from);
                server
            };
            let pkt = buf[..n].to_vec();
            if rng.below(100) < drop_pct {
                continue;
            }
            if held.is_none() && rng.below(100) < reorder_pct {
                held = Some((pkt, to));
                continue;
            }
            let _ = sock.send_to(&pkt, to).await;
            if let Some((p, t)) = held.take() {
                let _ = sock.send_to(&p, t).await;
            }
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lossy_reordering_relay_delivers_identical_data() {
    let server = UtpSocket::bind(loopback()).await.unwrap();
    let client = UtpSocket::bind(loopback()).await.unwrap();
    let relay = lossy_relay(server.local_addr().unwrap(), 0xdecaf, 5, 5).await;
    let (c, s) = timeout(Duration::from_secs(30), async {
        let (c, s) = tokio::join!(client.connect(relay), server.accept());
        (c.unwrap(), s.unwrap().0)
    })
    .await
    .expect("connect through relay timed out");
    let up = data(3, 1 << 20);
    let down = data(4, 256 << 10);
    let start = Instant::now();
    let (got_by_server, got_by_client) = timeout(Duration::from_secs(240), async {
        tokio::join!(exchange(s, down.clone()), exchange(c, up.clone()))
    })
    .await
    .expect("lossy transfer timed out");
    eprintln!("lossy 1.25 MiB in {:?}", start.elapsed());
    assert!(got_by_server == up);
    assert!(got_by_client == down);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_parallel_streams_on_one_socket() {
    const STREAMS: usize = 32;
    let server = UtpSocket::bind(loopback()).await.unwrap();
    let client = UtpSocket::bind(loopback()).await.unwrap();
    let target = server.local_addr().unwrap();
    // Echo server.
    let srv = server.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = srv.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = tokio::io::split(stream);
                tokio::io::copy(&mut r, &mut w).await.unwrap();
                w.shutdown().await.unwrap();
            });
        }
    });
    let mut tasks = Vec::new();
    for i in 0..STREAMS {
        let client = client.clone();
        tasks.push(tokio::spawn(async move {
            let stream = client.connect(target).await.unwrap();
            let out = data(100 + i as u64, 100_000 + i * 1000);
            let back = exchange(stream, out.clone()).await;
            assert!(back == out, "stream {i} corrupted");
        }));
    }
    timeout(Duration::from_secs(120), async {
        for t in tasks {
            t.await.unwrap();
        }
    })
    .await
    .expect("parallel streams timed out");
}

#[tokio::test]
async fn connect_to_closed_port_fails_in_bounded_time() {
    let dead = {
        let s = std::net::UdpSocket::bind(loopback()).unwrap();
        s.local_addr().unwrap()
    };
    let client = UtpSocket::bind(loopback()).await.unwrap();
    let start = Instant::now();
    let r = timeout(Duration::from_secs(15), client.connect(dead))
        .await
        .expect("connect did not give up");
    assert!(r.is_err());
    eprintln!("connect failed after {:?}: {:?}", start.elapsed(), r.err());
}

#[tokio::test]
async fn reset_after_peer_socket_goes_away() {
    let server = UtpSocket::bind(loopback()).await.unwrap();
    let client = UtpSocket::bind(loopback()).await.unwrap();
    let (mut c, s) = pair(&server, &client, server.local_addr().unwrap()).await;
    c.write_all(b"hello").await.unwrap();
    let mut s = s;
    let mut buf = [0u8; 5];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello");
    drop(s);
    drop(server);
    // The server side FINs; the client reads EOF.
    let mut rest = Vec::new();
    timeout(Duration::from_secs(10), c.read_to_end(&mut rest))
        .await
        .expect("no eof")
        .unwrap();
    assert!(rest.is_empty());
}

/// Release build throughput on loopback. Run with
/// `cargo test --release -p waypoint-core --test utp -- --ignored --nocapture`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn bench_loopback_throughput() {
    let server = UtpSocket::bind(loopback()).await.unwrap();
    let client = UtpSocket::bind(loopback()).await.unwrap();
    let (mut c, mut s) = pair(&server, &client, server.local_addr().unwrap()).await;
    let len = 256usize << 20;
    let chunk = vec![0x5au8; 64 << 10];
    let start = Instant::now();
    let writer = tokio::spawn(async move {
        let mut sent = 0;
        while sent < len {
            c.write_all(&chunk).await.unwrap();
            sent += chunk.len();
        }
        c.shutdown().await.unwrap();
        c
    });
    let mut buf = vec![0u8; 256 << 10];
    let mut got = 0;
    loop {
        let n = s.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        got += n;
    }
    let secs = start.elapsed().as_secs_f64();
    let _c = writer.await.unwrap();
    assert_eq!(got, len);
    eprintln!(
        "utp loopback: {} MiB in {:.2} s = {:.1} MiB/s",
        len >> 20,
        secs,
        (len >> 20) as f64 / secs
    );
}
