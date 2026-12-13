//! Edge: the single place that opens outbound sockets.
//!
//! Peers, trackers and DHT all dial through here, so `bind_address` cannot be
//! bypassed by one forgotten call site. When a bind address is set and the bind
//! fails, nothing connects: there is no fallback to another interface. DNS uses
//! the system resolver and is not bound (PLAN 4.4).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::net::{TcpSocket, TcpStream, UdpSocket};

use crate::limits;

/// Outbound socket settings shared by every dialer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetConfig {
    /// Local address every socket binds to (for example a VPN interface). `None` = any.
    pub bind_address: Option<IpAddr>,
    /// TCP connect timeout.
    pub connect_timeout: Duration,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            bind_address: None,
            connect_timeout: limits::CONNECT_TIMEOUT,
        }
    }
}

impl NetConfig {
    /// Whether this config can reach `addr` (a bound socket only reaches its own family).
    pub fn can_reach(&self, addr: &SocketAddr) -> bool {
        self.bind_address
            .is_none_or(|b| b.is_ipv4() == addr.is_ipv4())
    }
}

fn family_mismatch(addr: SocketAddr) -> io::Error {
    io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        format!("bind address family does not match {addr}"),
    )
}

/// Opens a TCP connection to `addr`, bound to `cfg.bind_address` when set, with
/// the connect timeout and `TCP_NODELAY`.
pub async fn tcp(addr: SocketAddr, cfg: &NetConfig) -> io::Result<TcpStream> {
    if !cfg.can_reach(&addr) {
        return Err(family_mismatch(addr));
    }
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    if let Some(ip) = cfg.bind_address {
        socket.bind(SocketAddr::new(ip, 0))?;
    }
    let stream = tokio::time::timeout(cfg.connect_timeout, socket.connect(addr))
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("connect to {addr} timed out"),
            )
        })??;
    stream.set_nodelay(true)?;
    Ok(stream)
}

/// Resolves `host` with the system resolver (IP literals pass straight through)
/// and keeps only addresses this config can reach.
pub async fn resolve(host: &str, port: u16, cfg: &NetConfig) -> io::Result<Vec<SocketAddr>> {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let all: Vec<SocketAddr> = match bare.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, port)],
        Err(_) => tokio::net::lookup_host((bare, port)).await?.collect(),
    };
    let usable: Vec<SocketAddr> = all.into_iter().filter(|a| cfg.can_reach(a)).collect();
    if usable.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no usable address for {bare}"),
        ));
    }
    Ok(usable)
}

/// Resolves `host` and connects to each address in turn until one works.
pub async fn tcp_host(host: &str, port: u16, cfg: &NetConfig) -> io::Result<TcpStream> {
    let mut last = None;
    for addr in resolve(host, port, cfg).await? {
        match tcp(addr, cfg).await {
            Ok(s) => return Ok(s),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address")))
}

/// Binds a UDP socket on `port` (0 = any), to `cfg.bind_address` when set,
/// otherwise to the IPv4 wildcard.
pub async fn udp(cfg: &NetConfig, port: u16) -> io::Result<UdpSocket> {
    let ip = cfg
        .bind_address
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    UdpSocket::bind(SocketAddr::new(ip, port)).await
}

/// Binds a UDP socket of the given family. With a bind address set, the family
/// must match it, otherwise this fails (no fallback).
pub async fn udp_family(cfg: &NetConfig, port: u16, ipv6: bool) -> io::Result<UdpSocket> {
    let ip = match cfg.bind_address {
        Some(ip) if ip.is_ipv6() == ipv6 => ip,
        Some(ip) => {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!(
                    "bind address {ip} cannot open an IPv{} socket",
                    if ipv6 { 6 } else { 4 }
                ),
            ));
        }
        None if ipv6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        None => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    };
    UdpSocket::bind(SocketAddr::new(ip, port)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn connects_with_nodelay_and_bind() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = NetConfig {
            bind_address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ..NetConfig::default()
        };
        let s = tcp(addr, &cfg).await.unwrap();
        assert!(s.nodelay().unwrap());
        assert_eq!(
            s.local_addr().unwrap().ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        let s = tcp_host("127.0.0.1", addr.port(), &NetConfig::default())
            .await
            .unwrap();
        assert!(s.nodelay().unwrap());
    }

    #[tokio::test]
    async fn bind_family_mismatch_does_not_fall_back() {
        let cfg = NetConfig {
            bind_address: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            ..NetConfig::default()
        };
        let err = tcp("127.0.0.1:9".parse().unwrap(), &cfg).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);
        assert!(resolve("127.0.0.1", 1, &cfg).await.is_err());
        assert!(udp_family(&cfg, 0, false).await.is_err());
    }

    #[tokio::test]
    async fn bind_to_unowned_address_fails() {
        // TEST-NET-1 is never a local address, so the bind must fail.
        let cfg = NetConfig {
            bind_address: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            ..NetConfig::default()
        };
        assert!(tcp("127.0.0.1:9".parse().unwrap(), &cfg).await.is_err());
        assert!(udp(&cfg, 0).await.is_err());
    }

    #[tokio::test]
    async fn resolve_literals() {
        let cfg = NetConfig::default();
        assert_eq!(
            resolve("[::1]", 80, &cfg).await.unwrap(),
            vec!["[::1]:80".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            resolve("10.1.2.3", 1, &cfg).await.unwrap(),
            vec!["10.1.2.3:1".parse::<SocketAddr>().unwrap()]
        );
        let s = udp(&cfg, 0).await.unwrap();
        assert!(s.local_addr().unwrap().is_ipv4());
    }
}
