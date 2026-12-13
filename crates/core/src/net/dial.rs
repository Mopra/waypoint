//! Edge: the single place that opens outbound sockets.
//!
//! Peers, trackers and DHT all dial through here, so `bind_address` and `proxy`
//! cannot be bypassed by one forgotten call site. When a bind address is set and
//! the bind fails, nothing connects: there is no fallback to another interface.
//! DNS uses the system resolver and is not bound (PLAN 4.4).
//!
//! On Linux a bind device (`SO_BINDTODEVICE`, for example a VPN's `tun0`) can
//! pin every socket to one interface, also with no fallback. Elsewhere a
//! configured device makes every socket fail, rather than silently ignoring it.
//!
//! With a SOCKS5 proxy set, every TCP connection goes through it, hostnames are
//! sent to the proxy unresolved (no DNS leak), local DNS for anything but the
//! proxy itself is refused, and UDP is refused: there is no silent direct
//! fallback. The bind address then applies to the connection to the proxy.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::net::{TcpSocket, TcpStream, UdpSocket};

use super::socks5::{self, ProxyConfig, TargetAddr};
use crate::limits;

/// Outbound socket settings shared by every dialer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetConfig {
    /// Local address every socket binds to (for example a VPN interface). `None` = any.
    pub bind_address: Option<IpAddr>,
    /// TCP connect timeout.
    pub connect_timeout: Duration,
    /// SOCKS5 proxy for all outbound TCP. While set, UDP and local DNS are refused.
    pub proxy: Option<ProxyConfig>,
    /// Network interface every socket is bound to (Linux only), for example `tun0`.
    pub bind_device: Option<String>,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            bind_address: None,
            connect_timeout: limits::CONNECT_TIMEOUT,
            proxy: None,
            bind_device: None,
        }
    }
}

/// Why a bind device cannot be used on this OS.
pub const BIND_DEVICE_UNSUPPORTED: &str = "bind_device is only supported on Linux";

#[cfg(target_os = "linux")]
fn device_error(name: &str, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("binding to network device {name}: {e}"))
}

/// Binds a TCP socket to `cfg.bind_device`, if set (Linux only; an error
/// elsewhere, so nothing connects around the device).
pub fn device_tcp(socket: &TcpSocket, cfg: &NetConfig) -> io::Result<()> {
    let Some(name) = cfg.bind_device.as_deref() else {
        return Ok(());
    };
    #[cfg(target_os = "linux")]
    {
        socket
            .bind_device(Some(name.as_bytes()))
            .map_err(|e| device_error(name, e))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, name);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            BIND_DEVICE_UNSUPPORTED,
        ))
    }
}

/// Binds a UDP socket to `cfg.bind_device`, if set (Linux only; an error
/// elsewhere).
pub fn device_udp(socket: &UdpSocket, cfg: &NetConfig) -> io::Result<()> {
    let Some(name) = cfg.bind_device.as_deref() else {
        return Ok(());
    };
    #[cfg(target_os = "linux")]
    {
        socket
            .bind_device(Some(name.as_bytes()))
            .map_err(|e| device_error(name, e))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, name);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            BIND_DEVICE_UNSUPPORTED,
        ))
    }
}

/// A listening TCP socket on `addr`, bound to the bind device when set.
pub fn tcp_listener(addr: SocketAddr, cfg: &NetConfig) -> io::Result<tokio::net::TcpListener> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    device_tcp(&socket, cfg)?;
    socket.bind(addr)?;
    socket.listen(1024)
}

impl NetConfig {
    /// Whether this config can reach `addr`. A bound socket only reaches its own
    /// family; through a proxy any target is reachable (the proxy connects).
    pub fn can_reach(&self, addr: &SocketAddr) -> bool {
        self.proxy.is_some() || self.bind_reaches(addr)
    }

    fn bind_reaches(&self, addr: &SocketAddr) -> bool {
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

fn udp_disabled() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "UDP is disabled while a SOCKS5 proxy is set",
    )
}

/// Opens a TCP connection to `addr`, bound to `cfg.bind_address` when set, with
/// the connect timeout and `TCP_NODELAY`. Goes through the proxy when one is set.
pub async fn tcp(addr: SocketAddr, cfg: &NetConfig) -> io::Result<TcpStream> {
    match &cfg.proxy {
        Some(proxy) => via_proxy(&TargetAddr::Ip(addr), proxy, cfg).await,
        None => tcp_direct(addr, cfg).await,
    }
}

async fn tcp_direct(addr: SocketAddr, cfg: &NetConfig) -> io::Result<TcpStream> {
    if !cfg.bind_reaches(&addr) {
        return Err(family_mismatch(addr));
    }
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    device_tcp(&socket, cfg)?;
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

/// Connects to the proxy directly (bound, with timeout and `TCP_NODELAY`) and
/// runs the SOCKS5 handshake for `target` within [`limits::HANDSHAKE_TIMEOUT`].
async fn via_proxy(
    target: &TargetAddr,
    proxy: &ProxyConfig,
    cfg: &NetConfig,
) -> io::Result<TcpStream> {
    let context = |e: io::Error| io::Error::new(e.kind(), format!("via {proxy} to {target}: {e}"));
    let mut stream = tcp_host_direct(&proxy.host, proxy.port, cfg)
        .await
        .map_err(context)?;
    tokio::time::timeout(
        limits::HANDSHAKE_TIMEOUT,
        socks5::handshake(&mut stream, target, proxy.credentials()),
    )
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("SOCKS5 handshake with {proxy} timed out"),
        )
    })?
    .map_err(context)?;
    Ok(stream)
}

fn ip_literal(host: &str) -> (&str, Option<IpAddr>) {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    (bare, bare.parse::<IpAddr>().ok())
}

/// Resolves `host` with the system resolver (IP literals pass straight through)
/// and keeps only addresses this config can reach. While a proxy is set, only IP
/// literals are accepted: a hostname is refused so it cannot leak to local DNS.
pub async fn resolve(host: &str, port: u16, cfg: &NetConfig) -> io::Result<Vec<SocketAddr>> {
    if cfg.proxy.is_some() {
        return match ip_literal(host) {
            (_, Some(ip)) => Ok(vec![SocketAddr::new(ip, port)]),
            (bare, None) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("local DNS for {bare} is disabled while a SOCKS5 proxy is set"),
            )),
        };
    }
    resolve_direct(host, port, cfg).await
}

async fn resolve_direct(host: &str, port: u16, cfg: &NetConfig) -> io::Result<Vec<SocketAddr>> {
    let (bare, ip) = ip_literal(host);
    let all: Vec<SocketAddr> = match ip {
        Some(ip) => vec![SocketAddr::new(ip, port)],
        None => tokio::net::lookup_host((bare, port)).await?.collect(),
    };
    let usable: Vec<SocketAddr> = all.into_iter().filter(|a| cfg.bind_reaches(a)).collect();
    if usable.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no usable address for {bare}"),
        ));
    }
    Ok(usable)
}

/// Resolves `host` and connects to each address in turn until one works. With a
/// proxy set, the hostname goes to the proxy unresolved instead.
pub async fn tcp_host(host: &str, port: u16, cfg: &NetConfig) -> io::Result<TcpStream> {
    match &cfg.proxy {
        Some(proxy) => via_proxy(&TargetAddr::from_host(host, port), proxy, cfg).await,
        None => tcp_host_direct(host, port, cfg).await,
    }
}

async fn tcp_host_direct(host: &str, port: u16, cfg: &NetConfig) -> io::Result<TcpStream> {
    let mut failed = Vec::new();
    for addr in resolve_direct(host, port, cfg).await? {
        match tcp_direct(addr, cfg).await {
            Ok(s) => return Ok(s),
            Err(e) => failed.push((addr, e)),
        }
    }
    Err(combine_errors(failed))
}

/// One error for a host whose addresses all failed. With one address it is
/// that error. With several it names the most useful error per address
/// family, for example `IPv4: connect to 1.2.3.4:80 timed out; IPv6: network
/// unreachable`. Its kind comes from the most telling error: a timeout or a
/// refusal says more than an unreachable IPv6 route on a host without IPv6.
fn combine_errors(failed: Vec<(SocketAddr, io::Error)>) -> io::Error {
    fn rank(e: &io::Error) -> u8 {
        match e.kind() {
            io::ErrorKind::TimedOut => 3,
            io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset => 2,
            io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::AddrNotAvailable => 0,
            _ => 1,
        }
    }
    let mut v4: Option<(SocketAddr, io::Error)> = None;
    let mut v6: Option<(SocketAddr, io::Error)> = None;
    for (addr, e) in failed {
        let slot = if addr.is_ipv4() { &mut v4 } else { &mut v6 };
        if slot.as_ref().is_none_or(|(_, old)| rank(&e) > rank(old)) {
            *slot = Some((addr, e));
        }
    }
    match (v4, v6) {
        (None, None) => io::Error::new(io::ErrorKind::NotFound, "no address"),
        (Some((_, e)), None) | (None, Some((_, e))) => e,
        (Some((a4, e4)), Some((a6, e6))) => {
            let kind = if rank(&e6) > rank(&e4) {
                e6.kind()
            } else {
                e4.kind()
            };
            io::Error::new(kind, format!("IPv4 {a4}: {e4}; IPv6 {a6}: {e6}"))
        }
    }
}

/// Binds a UDP socket on `port` (0 = any), to `cfg.bind_address` when set,
/// otherwise to the IPv4 wildcard. Fails with `Unsupported` while a proxy is set.
pub async fn udp(cfg: &NetConfig, port: u16) -> io::Result<UdpSocket> {
    if cfg.proxy.is_some() {
        return Err(udp_disabled());
    }
    let ip = cfg
        .bind_address
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let socket = UdpSocket::bind(SocketAddr::new(ip, port)).await?;
    device_udp(&socket, cfg)?;
    Ok(socket)
}

/// Binds a UDP socket of the given family. With a bind address set, the family
/// must match it, otherwise this fails (no fallback). Fails with `Unsupported`
/// while a proxy is set.
pub async fn udp_family(cfg: &NetConfig, port: u16, ipv6: bool) -> io::Result<UdpSocket> {
    if cfg.proxy.is_some() {
        return Err(udp_disabled());
    }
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
    let socket = UdpSocket::bind(SocketAddr::new(ip, port)).await?;
    device_udp(&socket, cfg)?;
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn errors_are_reported_per_family() {
        let e = |k: io::ErrorKind, m: &str| io::Error::new(k, m.to_string());
        let v4: SocketAddr = "192.0.2.1:80".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:80".parse().unwrap();
        let both = combine_errors(vec![
            (v4, e(io::ErrorKind::TimedOut, "timed out")),
            (
                v6,
                e(io::ErrorKind::NetworkUnreachable, "network unreachable"),
            ),
        ]);
        assert_eq!(both.kind(), io::ErrorKind::TimedOut);
        let text = both.to_string();
        assert!(text.contains("IPv4 192.0.2.1:80: timed out"), "{text}");
        assert!(
            text.contains("IPv6 [2001:db8::1]:80: network unreachable"),
            "{text}"
        );
        let one = combine_errors(vec![(v4, e(io::ErrorKind::ConnectionRefused, "refused"))]);
        assert_eq!(one.kind(), io::ErrorKind::ConnectionRefused);
        // Within a family the more telling error is kept.
        let v4b: SocketAddr = "192.0.2.2:80".parse().unwrap();
        let kept = combine_errors(vec![
            (v4, e(io::ErrorKind::HostUnreachable, "unreachable")),
            (v4b, e(io::ErrorKind::TimedOut, "timed out")),
        ]);
        assert_eq!(kept.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn net_config_carries_the_bind_device() {
        assert_eq!(NetConfig::default().bind_device, None);
        let cfg = NetConfig {
            bind_device: Some("tun0".into()),
            ..NetConfig::default()
        };
        assert_eq!(cfg.clone().bind_device.as_deref(), Some("tun0"));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn bind_device_lo_works_and_a_missing_device_fails() {
        let lo = NetConfig {
            bind_device: Some("lo".into()),
            ..NetConfig::default()
        };
        let listener = tcp_listener("127.0.0.1:0".parse().unwrap(), &lo).unwrap();
        let addr = listener.local_addr().unwrap();
        tcp(addr, &lo).await.unwrap();
        udp(&lo, 0).await.unwrap();
        let missing = NetConfig {
            bind_device: Some("wp-no-such0".into()),
            ..NetConfig::default()
        };
        let err = tcp(addr, &missing).await.unwrap_err();
        assert!(err.to_string().contains("wp-no-such0"), "{err}");
        assert!(udp(&missing, 0).await.is_err());
        assert!(tcp_listener("127.0.0.1:0".parse().unwrap(), &missing).is_err());
    }

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn bind_device_is_refused_off_linux() {
        let cfg = NetConfig {
            bind_device: Some("lo".into()),
            ..NetConfig::default()
        };
        let err = udp(&cfg, 0).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        let err = tcp("127.0.0.1:9".parse().unwrap(), &cfg).await.unwrap_err();
        assert!(err.to_string().contains("only supported on Linux"), "{err}");
    }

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

    #[tokio::test]
    async fn proxy_refuses_udp_and_local_dns() {
        assert_eq!(NetConfig::default().proxy, None);
        let cfg = NetConfig {
            proxy: Some(ProxyConfig::parse("socks5://127.0.0.1:1").unwrap()),
            bind_address: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            ..NetConfig::default()
        };
        for err in [
            udp(&cfg, 0).await.unwrap_err(),
            udp_family(&cfg, 0, false).await.unwrap_err(),
            udp_family(&cfg, 0, true).await.unwrap_err(),
        ] {
            assert_eq!(err.kind(), io::ErrorKind::Unsupported);
            assert!(err.to_string().contains("SOCKS5 proxy"));
        }
        let err = resolve("tracker.invalid", 80, &cfg).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        // Literals need no DNS, and any family is reachable through the proxy.
        assert_eq!(
            resolve("10.0.0.1", 2, &cfg).await.unwrap(),
            vec!["10.0.0.1:2".parse::<SocketAddr>().unwrap()]
        );
        assert!(cfg.can_reach(&"10.0.0.1:2".parse().unwrap()));
    }
}
