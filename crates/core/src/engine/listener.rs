//! Edge: inbound peer connections over TCP and uTP on the listen port.
//!
//! Each accepted stream gets its own handshake task (bounded by a semaphore
//! and `limits::HANDSHAKE_TIMEOUT`). The handshake finds the torrent by info
//! hash, plaintext or through MSE, and the established connection is handed
//! to that torrent's task. Not started while a proxy is set.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};

use super::Shared;
use super::torrent::TorrentCmd;
use crate::net::dial::{self, NetConfig};
use crate::peer::conn::{self, BoxStream, Ours, Transport};
use crate::utp::socket::UtpSocket;

/// Inbound handshakes running at once.
const HANDSHAKES_MAX: usize = 64;
/// Tries to find a port free for both TCP and UDP when the port is 0.
const PORT_TRIES: usize = 8;

/// Binds the TCP listener and, unless `want_utp` is false, a uTP socket on
/// the same port number. A busy fixed port falls back to a free one, logged.
pub(crate) async fn bind(
    net: &NetConfig,
    port: u16,
    want_utp: bool,
) -> io::Result<(TcpListener, Option<UtpSocket>)> {
    let ip = net
        .bind_address
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let mut last = None;
    for attempt in 0..PORT_TRIES {
        let try_port = if attempt == 0 { port } else { 0 };
        let tcp = match dial::tcp_listener(SocketAddr::new(ip, try_port), net) {
            Ok(l) => l,
            Err(e) => {
                let busy = e.kind() == io::ErrorKind::AddrInUse;
                if !busy && (net.bind_address.is_some() || net.bind_device.is_some()) {
                    // A bind address or device that cannot be bound: no fallback.
                    return Err(e);
                }
                if attempt == 0 {
                    eprintln!(
                        "waypoint: warning: listen port {port} is busy ({e}), listening on a free port instead"
                    );
                }
                last = Some(e);
                continue;
            }
        };
        if !want_utp {
            return Ok((tcp, None));
        }
        let actual = tcp.local_addr()?.port();
        match UtpSocket::bind_on(SocketAddr::new(ip, actual), net.bind_device.clone()).await {
            Ok(u) => return Ok((tcp, Some(u))),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::other("no free port")))
}

/// Accepts until `stop` turns true. Without `tcp` (a uTP only engine) only
/// uTP is accepted.
pub(crate) fn spawn(
    shared: Arc<Shared>,
    tcp: Option<TcpListener>,
    utp: Option<UtpSocket>,
    stop: watch::Receiver<bool>,
) {
    let permits = Arc::new(Semaphore::new(HANDSHAKES_MAX));
    if let Some(tcp) = tcp {
        let (shared, permits, mut stop) = (Arc::clone(&shared), Arc::clone(&permits), stop.clone());
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    r = tcp.accept() => {
                        let Ok((s, addr)) = r else { continue };
                        let _ = s.set_nodelay(true);
                        handle(&shared, &permits, Box::new(s), addr, Transport::Tcp);
                    }
                    _ = stop.changed() => break,
                }
            }
        });
    }
    if let Some(utp) = utp {
        let mut stop = stop;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    r = utp.accept() => {
                        let Ok((s, addr)) = r else { break };
                        handle(&shared, &permits, Box::new(s), addr, Transport::Utp);
                    }
                    _ = stop.changed() => break,
                }
            }
        });
    }
}

fn handle(
    shared: &Arc<Shared>,
    permits: &Arc<Semaphore>,
    stream: BoxStream,
    addr: SocketAddr,
    transport: Transport,
) {
    let Ok(permit) = Arc::clone(permits).try_acquire_owned() else {
        return;
    };
    // Counted from the first byte: limits the total and the number per IP.
    let Some(slot) = shared.try_slot(addr.ip()) else {
        return;
    };
    let shared = Arc::clone(shared);
    tokio::spawn(async move {
        let _permit = permit;
        let known = shared.known_hashes();
        if known.is_empty() {
            return;
        }
        let ours = Ours {
            peer_id: shared.peer_id,
            dht: shared.dht().is_some(),
        };
        match conn::inbound(stream, addr, transport, known, ours, shared.policy()).await {
            Ok(est) => {
                shared
                    .incoming_seen
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                if let Some(tx) = shared.torrent_sender(&est.info_hash) {
                    let _ = tx.try_send(TorrentCmd::Inbound(Box::new(est), slot));
                }
            }
            Err(e) => shared.record_failure(e.cause()),
        }
    });
}
