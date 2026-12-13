//! SOCKS5 through `net::dial` against a small in-test proxy on loopback.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use waypoint_core::net::dial::{self, NetConfig};
use waypoint_core::net::http;
use waypoint_core::net::socks5::{ProxyConfig, TargetAddr};

/// What the proxy saw for each CONNECT, plus the client's source address.
#[derive(Default)]
struct Seen {
    targets: Vec<TargetAddr>,
    peers: Vec<SocketAddr>,
}

/// A minimal SOCKS5 server: optional user/pass, CONNECT only. Any domain name is
/// connected to `domain_to` on loopback, so a name that resolves nowhere still
/// works, which proves the client sent it unresolved.
async fn start_proxy(
    creds: Option<(&'static str, &'static str)>,
    domain_to: Ipv4Addr,
) -> (SocketAddr, Arc<Mutex<Seen>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let seen2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let (s, peer) = listener.accept().await.unwrap();
            seen2.lock().unwrap().peers.push(peer);
            let seen = seen2.clone();
            tokio::spawn(async move {
                let _ = serve(s, creds, domain_to, seen).await;
            });
        }
    });
    (addr, seen)
}

async fn serve(
    mut s: TcpStream,
    creds: Option<(&str, &str)>,
    domain_to: Ipv4Addr,
    seen: Arc<Mutex<Seen>>,
) -> io::Result<()> {
    let mut head = [0u8; 2];
    s.read_exact(&mut head).await?;
    assert_eq!(head[0], 5);
    let mut methods = vec![0u8; head[1] as usize];
    s.read_exact(&mut methods).await?;
    let want = if creds.is_some() { 2 } else { 0 };
    if !methods.contains(&want) {
        s.write_all(&[5, 0xFF]).await?;
        return Ok(());
    }
    s.write_all(&[5, want]).await?;
    if let Some((user, pass)) = creds {
        let mut v = [0u8; 2];
        s.read_exact(&mut v).await?;
        assert_eq!(v[0], 1);
        let mut u = vec![0u8; v[1] as usize];
        s.read_exact(&mut u).await?;
        let mut pl = [0u8; 1];
        s.read_exact(&mut pl).await?;
        let mut p = vec![0u8; pl[0] as usize];
        s.read_exact(&mut p).await?;
        if u != user.as_bytes() || p != pass.as_bytes() {
            s.write_all(&[1, 1]).await?;
            return Ok(());
        }
        s.write_all(&[1, 0]).await?;
    }
    let mut req = [0u8; 4];
    s.read_exact(&mut req).await?;
    assert_eq!(&req[..3], &[5, 1, 0]);
    let target = match req[3] {
        1 => {
            let mut a = [0u8; 6];
            s.read_exact(&mut a).await?;
            let ip = Ipv4Addr::new(a[0], a[1], a[2], a[3]);
            TargetAddr::Ip(SocketAddr::new(
                IpAddr::V4(ip),
                u16::from_be_bytes([a[4], a[5]]),
            ))
        }
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            let mut name = vec![0u8; l[0] as usize + 2];
            s.read_exact(&mut name).await?;
            let port = u16::from_be_bytes([name[name.len() - 2], name[name.len() - 1]]);
            name.truncate(l[0] as usize);
            TargetAddr::Domain(String::from_utf8(name).unwrap(), port)
        }
        other => panic!("unexpected address type {other}"),
    };
    seen.lock().unwrap().targets.push(target.clone());
    let dest = match &target {
        TargetAddr::Ip(a) => *a,
        TargetAddr::Domain(_, port) => SocketAddr::new(IpAddr::V4(domain_to), *port),
    };
    let mut upstream = match TcpStream::connect(dest).await {
        Ok(u) => u,
        Err(_) => {
            // X'05' connection refused, with a zero bound address.
            s.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Ok(());
        }
    };
    let bound = upstream.local_addr()?;
    let mut reply = vec![5, 0, 0, 1];
    match bound.ip() {
        IpAddr::V4(ip) => reply.extend_from_slice(&ip.octets()),
        IpAddr::V6(_) => reply.extend_from_slice(&[0, 0, 0, 0]),
    }
    reply.extend_from_slice(&bound.port().to_be_bytes());
    s.write_all(&reply).await?;
    tokio::io::copy_bidirectional(&mut s, &mut upstream).await?;
    Ok(())
}

async fn start_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

fn cfg_for(proxy: SocketAddr, auth: Option<(&str, &str)>) -> NetConfig {
    let url = match auth {
        Some((u, p)) => format!("socks5://{u}:{p}@{proxy}"),
        None => format!("socks5://{proxy}"),
    };
    NetConfig {
        proxy: Some(ProxyConfig::parse(&url).unwrap()),
        ..NetConfig::default()
    }
}

async fn echo_roundtrip(mut s: TcpStream) {
    s.write_all(b"ping through the proxy").await.unwrap();
    let mut back = [0u8; 22];
    s.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"ping through the proxy");
}

#[tokio::test]
async fn ipv4_target_no_auth() {
    let echo = start_echo().await;
    let (proxy, seen) = start_proxy(None, Ipv4Addr::LOCALHOST).await;
    let s = dial::tcp(echo, &cfg_for(proxy, None)).await.unwrap();
    assert!(s.nodelay().unwrap());
    assert_eq!(s.peer_addr().unwrap(), proxy);
    echo_roundtrip(s).await;
    assert_eq!(seen.lock().unwrap().targets, vec![TargetAddr::Ip(echo)]);
}

#[tokio::test]
async fn domain_target_with_auth_is_sent_unresolved() {
    let echo = start_echo().await;
    let (proxy, seen) = start_proxy(Some(("alice", "s3cret:@")), Ipv4Addr::LOCALHOST).await;
    // ".invalid" never resolves (RFC 6761), so this only works if the proxy resolves it.
    let cfg = cfg_for(proxy, Some(("alice", "s3cret%3A%40")));
    let s = dial::tcp_host("echo.invalid", echo.port(), &cfg)
        .await
        .unwrap();
    echo_roundtrip(s).await;
    assert_eq!(
        seen.lock().unwrap().targets,
        vec![TargetAddr::Domain("echo.invalid".into(), echo.port())]
    );
    // IP literals given as host strings go out as addresses, not names.
    let s = dial::tcp_host("127.0.0.1", echo.port(), &cfg)
        .await
        .unwrap();
    echo_roundtrip(s).await;
    assert_eq!(seen.lock().unwrap().targets[1], TargetAddr::Ip(echo));
}

#[tokio::test]
async fn wrong_password_fails() {
    let echo = start_echo().await;
    let (proxy, seen) = start_proxy(Some(("alice", "right")), Ipv4Addr::LOCALHOST).await;
    let err = dial::tcp(echo, &cfg_for(proxy, Some(("alice", "wrong"))))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    let msg = err.to_string();
    assert!(msg.contains("username or password"), "{msg}");
    assert!(!msg.contains("wrong"), "password leaked: {msg}");
    // No credentials at all: the proxy accepts none of the offered methods.
    let err = dial::tcp(echo, &cfg_for(proxy, None)).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(seen.lock().unwrap().targets.is_empty());
}

#[tokio::test]
async fn proxy_reply_code_maps_to_io_kind() {
    // Grab a free port and close it, so the proxy's connect is refused.
    let closed = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let (proxy, _) = start_proxy(None, Ipv4Addr::LOCALHOST).await;
    let err = dial::tcp(closed, &cfg_for(proxy, None)).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
}

#[tokio::test]
async fn udp_is_refused_while_proxy_is_set() {
    let cfg = cfg_for("127.0.0.1:1".parse().unwrap(), None);
    let err = dial::udp(&cfg, 0).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    assert_eq!(
        err.to_string(),
        "UDP is disabled while a SOCKS5 proxy is set"
    );
    assert!(dial::udp_family(&cfg, 0, true).await.is_err());
}

#[tokio::test]
async fn bind_address_applies_to_the_proxy_connection() {
    let echo = start_echo().await;
    let (proxy, seen) = start_proxy(None, Ipv4Addr::LOCALHOST).await;
    let mut cfg = cfg_for(proxy, None);
    cfg.bind_address = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    echo_roundtrip(dial::tcp(echo, &cfg).await.unwrap()).await;
    assert_eq!(seen.lock().unwrap().peers[0].ip(), Ipv4Addr::LOCALHOST);
    // A bind address this machine does not own: nothing connects, no fallback.
    cfg.bind_address = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    assert!(dial::tcp(echo, &cfg).await.is_err());
    assert_eq!(seen.lock().unwrap().peers.len(), 1);
}

#[tokio::test]
async fn http_get_through_proxy() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut req = Vec::new();
        let mut buf = [0u8; 512];
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = s.read(&mut buf).await.unwrap();
            assert!(n > 0);
            req.extend_from_slice(&buf[..n]);
        }
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
            .await
            .unwrap();
        String::from_utf8(req).unwrap()
    });
    let (proxy, seen) = start_proxy(Some(("u", "p")), Ipv4Addr::LOCALHOST).await;
    let cfg = cfg_for(proxy, Some(("u", "p")));
    let url = format!("http://tracker.invalid:{port}/announce?x=1");
    let body = http::get(&url, &cfg, 1024).await.unwrap();
    assert_eq!(body, b"hello");
    let req = server.await.unwrap();
    assert!(req.starts_with("GET /announce?x=1 HTTP/1.1\r\n"), "{req}");
    assert!(
        req.contains(&format!("Host: tracker.invalid:{port}\r\n")),
        "{req}"
    );
    assert_eq!(
        seen.lock().unwrap().targets,
        vec![TargetAddr::Domain("tracker.invalid".into(), port)]
    );
}
