//! Edge: HTTP, HTTPS and UDP announce over `crate::net`.
//!
//! HTTP(S) goes through `net::http`, which dials hostnames with
//! `dial::tcp_host`, so under a SOCKS5 proxy the proxy resolves them. UDP trackers share one socket per address
//! family; a background task routes replies to waiting announces by
//! transaction id (and source address), so many announces can run at once.
//! Connection ids are cached per tracker address for their 60 second lifetime.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::{OnceCell, oneshot};
use tokio::task::JoinHandle;

use super::{
    AnnounceRequest, AnnounceResponse, TrackerError, TrackerKind, build_announce_url, tracker_kind,
    udp,
};
use crate::limits;
use crate::net::dial::{self, NetConfig};
use crate::net::http::{self, HttpError};

/// UDP attempts per announce, across connect and announce steps. With the
/// BEP 15 schedule (15 s, 30 s, 60 s) this gives up after 105 s; BEP 15 allows
/// up to 9, which is over an hour and too slow to fall through to the next tracker.
const UDP_ATTEMPTS: u32 = 3;
/// Why UDP announces are refused while a SOCKS5 proxy is set.
pub const UDP_PROXY_DISABLED: &str = "UDP trackers are disabled while a SOCKS5 proxy is set";

/// Announces to trackers of any supported kind.
pub struct TrackerClient {
    net: NetConfig,
    http_timeout: Duration,
    udp_first_timeout: Duration,
    udp_attempts: u32,
    udp_v4: OnceCell<UdpEndpoint>,
    udp_v6: OnceCell<UdpEndpoint>,
    connections: Mutex<HashMap<SocketAddr, (u64, Instant)>>,
}

impl TrackerClient {
    /// Creates a client. Opens no sockets: UDP sockets open on the first UDP
    /// announce, so a client with a proxy (where UDP is refused) still works for
    /// HTTP(S). Kept `async` and fallible for the contract.
    pub async fn new(net: NetConfig) -> io::Result<Self> {
        Ok(Self {
            net,
            http_timeout: limits::TRACKER_TIMEOUT,
            udp_first_timeout: udp::RETRY_BASE,
            udp_attempts: UDP_ATTEMPTS,
            udp_v4: OnceCell::new(),
            udp_v6: OnceCell::new(),
            connections: Mutex::new(HashMap::new()),
        })
    }

    /// Overrides timeouts: total HTTP time, first UDP retry timeout (doubles per
    /// attempt, BEP 15 shape) and UDP attempts. For tests and tuning.
    pub fn set_timeouts(&mut self, http_total: Duration, udp_first: Duration, udp_attempts: u32) {
        self.http_timeout = http_total;
        self.udp_first_timeout = udp_first;
        self.udp_attempts = udp_attempts.max(1);
    }

    /// Local address of the IPv4 UDP tracker socket, if open.
    pub fn udp_local_addr(&self) -> Option<SocketAddr> {
        self.udp_v4.get().and_then(|e| e.socket.local_addr().ok())
    }

    /// Announces to `url`, dispatching on its scheme.
    pub async fn announce(
        &self,
        url: &str,
        req: &AnnounceRequest,
    ) -> Result<AnnounceResponse, TrackerError> {
        match tracker_kind(url) {
            Some(TrackerKind::Http | TrackerKind::Https) => self.announce_http(url, req).await,
            Some(TrackerKind::Udp) => self.announce_udp(url, req).await,
            None => Err(TrackerError::UnsupportedUrl(url.to_string())),
        }
    }

    async fn announce_http(
        &self,
        url: &str,
        req: &AnnounceRequest,
    ) -> Result<AnnounceResponse, TrackerError> {
        let full = build_announce_url(url, req);
        let body = http::get_with_timeout(
            &full,
            &self.net,
            limits::TRACKER_BODY_MAX,
            self.http_timeout,
        )
        .await
        .map_err(|e| match e {
            HttpError::Timeout => TrackerError::Timeout,
            HttpError::TooLarge => TrackerError::TooLarge,
            HttpError::InvalidUrl(_) => TrackerError::UnsupportedUrl(url.to_string()),
            other => TrackerError::Network(other.to_string()),
        })?;
        super::parse_announce_response(&body)
    }

    async fn announce_udp(
        &self,
        url: &str,
        req: &AnnounceRequest,
    ) -> Result<AnnounceResponse, TrackerError> {
        if self.net.proxy.is_some() {
            // UDP cannot go through the proxy and must not leak around it (PLAN 4.4).
            return Err(TrackerError::Disabled(UDP_PROXY_DISABLED));
        }
        let (host, port) =
            parse_udp_url(url).ok_or_else(|| TrackerError::UnsupportedUrl(url.to_string()))?;
        let addrs = dial::resolve(&host, port, &self.net)
            .await
            .map_err(|e| TrackerError::Network(e.to_string()))?;
        // Prefer IPv4 when both exist: it works on more networks.
        let addr = addrs
            .iter()
            .find(|a| a.is_ipv4())
            .or_else(|| addrs.first())
            .copied()
            .ok_or_else(|| TrackerError::Network(format!("no address for {host}")))?;
        let endpoint = self
            .endpoint(addr.is_ipv6())
            .await
            .map_err(|e| TrackerError::Network(e.to_string()))?;

        let mut attempt = 0u32;
        loop {
            let conn_id = match self.cached_connection(addr) {
                Some(id) => id,
                None => {
                    let tid = random_u32();
                    let reply = endpoint
                        .request(
                            addr,
                            tid,
                            &udp::connect_request(tid),
                            self.udp_timeout(attempt),
                        )
                        .await;
                    match reply {
                        Ok(Some(buf)) => {
                            let id = udp::parse_connect_response(&buf, tid)?;
                            self.store_connection(addr, id);
                            id
                        }
                        Ok(None) => {
                            attempt += 1;
                            if attempt >= self.udp_attempts {
                                return Err(TrackerError::Timeout);
                            }
                            continue;
                        }
                        Err(e) => return Err(TrackerError::Network(e.to_string())),
                    }
                }
            };
            let tid = random_u32();
            let packet = udp::announce_request(conn_id, tid, req);
            match endpoint
                .request(addr, tid, &packet, self.udp_timeout(attempt))
                .await
            {
                Ok(Some(buf)) => {
                    return udp::parse_announce_response_family(&buf, tid, addr.is_ipv6());
                }
                Ok(None) => {
                    // The connection id may have expired on the tracker side; get a new one.
                    self.forget_connection(addr);
                    attempt += 1;
                    if attempt >= self.udp_attempts {
                        return Err(TrackerError::Timeout);
                    }
                }
                Err(e) => return Err(TrackerError::Network(e.to_string())),
            }
        }
    }

    fn udp_timeout(&self, attempt: u32) -> Duration {
        udp::retry_timeout_from(self.udp_first_timeout, attempt)
    }

    fn cached_connection(&self, addr: SocketAddr) -> Option<u64> {
        let map = self
            .connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        map.get(&addr)
            .filter(|(_, at)| at.elapsed() < udp::CONNECTION_ID_TTL)
            .map(|(id, _)| *id)
    }

    fn store_connection(&self, addr: SocketAddr, id: u64) {
        let mut map = self
            .connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        map.retain(|_, (_, at)| at.elapsed() < udp::CONNECTION_ID_TTL);
        map.insert(addr, (id, Instant::now()));
    }

    fn forget_connection(&self, addr: SocketAddr) {
        let mut map = self
            .connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        map.remove(&addr);
    }

    async fn endpoint(&self, ipv6: bool) -> io::Result<&UdpEndpoint> {
        let cell = if ipv6 { &self.udp_v6 } else { &self.udp_v4 };
        cell.get_or_try_init(|| async {
            let socket = dial::udp_family(&self.net, 0, ipv6).await?;
            Ok(UdpEndpoint::start(socket))
        })
        .await
    }
}

/// `udp://host:port[/path]` to host and port. IPv6 hosts in brackets.
fn parse_udp_url(url: &str) -> Option<(String, u16)> {
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("udp") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, p) = v6.split_once("]:")?;
        (h, p)
    } else {
        authority.rsplit_once(':')?
    };
    let port: u16 = port.parse().ok().filter(|p| *p != 0)?;
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port))
}

fn random_u32() -> u32 {
    // getrandom only fails when the OS has no entropy source at all; a clock
    // derived value is still a usable transaction id then.
    getrandom::u32().unwrap_or_else(|_| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0x5eed, |d| d.subsec_nanos())
    })
}

type Pending = HashMap<u32, (SocketAddr, oneshot::Sender<Vec<u8>>)>;

/// One shared UDP socket plus the task that routes replies by transaction id.
struct UdpEndpoint {
    socket: Arc<UdpSocket>,
    pending: Arc<Mutex<Pending>>,
    task: JoinHandle<()>,
}

impl UdpEndpoint {
    fn start(socket: UdpSocket) -> Self {
        let socket = Arc::new(socket);
        let pending: Arc<Mutex<Pending>> = Arc::default();
        let task = tokio::spawn(route(Arc::clone(&socket), Arc::clone(&pending)));
        Self {
            socket,
            pending,
            task,
        }
    }

    /// Sends `packet` and waits up to `timeout` for the reply with `tid` from
    /// `addr`. `Ok(None)` on timeout.
    async fn request(
        &self,
        addr: SocketAddr,
        tid: u32,
        packet: &[u8],
        timeout: Duration,
    ) -> io::Result<Option<Vec<u8>>> {
        let (tx, rx) = oneshot::channel();
        lock(&self.pending).insert(tid, (addr, tx));
        // Removes the waiter however this future ends, including cancellation.
        let _guard = PendingGuard {
            pending: &self.pending,
            tid,
        };
        self.socket.send_to(packet, addr).await?;
        Ok(tokio::time::timeout(timeout, rx)
            .await
            .ok()
            .and_then(Result::ok))
    }
}

fn lock(pending: &Mutex<Pending>) -> std::sync::MutexGuard<'_, Pending> {
    pending.lock().unwrap_or_else(PoisonError::into_inner)
}

struct PendingGuard<'a> {
    pending: &'a Mutex<Pending>,
    tid: u32,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        lock(self.pending).remove(&self.tid);
    }
}

impl Drop for UdpEndpoint {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Reads replies forever and hands each to the waiter with the same transaction
/// id and source address. Anything else is dropped.
async fn route(socket: Arc<UdpSocket>, pending: Arc<Mutex<Pending>>) {
    let mut buf = vec![0u8; udp::PACKET_MAX];
    loop {
        let (n, from) = match socket.recv_from(&mut buf).await {
            Ok(x) => x,
            // Windows reports ICMP port unreachable as a recv error; keep going.
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let packet = buf.get(..n).unwrap_or_default();
        let Ok((_, tid)) = udp::header(packet) else {
            continue;
        };
        let mut map = lock(&pending);
        if map.get(&tid).is_some_and(|(addr, _)| *addr == from)
            && let Some((_, tx)) = map.remove(&tid)
        {
            let _ = tx.send(packet.to_vec());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_urls() {
        assert_eq!(
            parse_udp_url("udp://tracker.example:1337/announce"),
            Some(("tracker.example".into(), 1337))
        );
        assert_eq!(parse_udp_url("UDP://[::1]:80"), Some(("::1".into(), 80)));
        assert_eq!(parse_udp_url("udp://h"), None);
        assert_eq!(parse_udp_url("udp://h:0"), None);
        assert_eq!(parse_udp_url("udp://:5"), None);
        assert_eq!(parse_udp_url("http://h:5"), None);
    }
}
