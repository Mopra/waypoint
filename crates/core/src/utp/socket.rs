//! Edge: uTP over a shared UDP socket, exposed as AsyncRead + AsyncWrite streams.
//!
//! One driver task owns the receive side of the UDP socket and every
//! [`Connection`] state machine (behind one mutex shared with the streams). It
//! demultiplexes datagrams by (peer address, connection id), runs timers and
//! sends what the state machines produce. Streams copy bytes in and out of
//! their connection under the lock and park wakers when they must wait.

use std::collections::{HashMap, VecDeque};
use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::Notify;

use super::{Connection, DATAGRAM_MAX, Packet, PacketType, State, reset_for};

/// Inbound connections waiting for `accept` before new SYNs are refused.
const ACCEPT_BACKLOG: usize = 128;
/// Inbound connections from one IP address waiting for `accept`. A SYN
/// is enough to take a slot and its source can be spoofed, so one source
/// may not fill the backlog. Loopback is exempt: it cannot be spoofed from
/// outside the host.
const BACKLOG_PER_SOURCE: usize = 8;
/// Tries for one datagram while the send buffer is full (backing off from
/// 0.2 ms to about 13 ms, about 50 ms in all).
const SEND_RETRIES: u32 = 8;
/// Datagrams handled per wakeup before sending what they produced.
const RECV_BATCH: usize = 256;
/// How long a dropped stream whose FIN was acknowledged keeps answering the peer.
const LINGER_US: u64 = 5_000_000;

type Key = (SocketAddr, u16);

struct Entry {
    conn: Connection,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    /// A stream (or the accept backlog) still refers to this entry.
    attached: bool,
    /// When the driver first saw it detached.
    detached_us: Option<u64>,
}

impl Entry {
    fn new(conn: Connection) -> Self {
        Self {
            conn,
            read_waker: None,
            write_waker: None,
            attached: true,
            detached_us: None,
        }
    }

    fn wake(&mut self) {
        if let Some(w) = self.read_waker.take() {
            w.wake();
        }
        if let Some(w) = self.write_waker.take() {
            w.wake();
        }
    }
}

#[derive(Default)]
struct Inner {
    conns: HashMap<Key, Entry>,
    backlog: VecDeque<Key>,
    accept_waker: Option<Waker>,
    /// Every `UtpSocket` handle is gone.
    closed: bool,
}

struct Shared {
    inner: Mutex<Inner>,
    notify: Notify,
    socket: Arc<UdpSocket>,
    local: SocketAddr,
    start: Instant,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn now_us(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_micros()).unwrap_or(u64::MAX)
    }
}

/// Marks the socket closed when the last handle goes away.
struct HandleGuard(Arc<Shared>);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        self.0.lock().closed = true;
        self.0.notify.notify_one();
    }
}

/// A uTP endpoint on one UDP port. Cheap to clone; the port closes when every
/// handle and every stream is gone.
#[derive(Clone)]
pub struct UtpSocket {
    shared: Arc<Shared>,
    _guard: Arc<HandleGuard>,
}

fn random_u64() -> u64 {
    getrandom::u64().unwrap_or_else(|_| {
        // Fall back to the clock; only sequence numbers and ids depend on it.
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        t ^ 0x9e37_79b9_7f4a_7c15
    })
}

impl UtpSocket {
    /// Bind a UDP socket and start the driver. Needs a tokio runtime.
    ///
    /// The driver runs on its own thread with a single threaded runtime, so
    /// CPU heavy tasks on the caller's runtime (hashing, RC4) cannot delay
    /// it: a late driver inflates the delay LEDBAT measures and lets the UDP
    /// receive buffer overflow, which both shrink the window.
    pub async fn bind(addr: SocketAddr) -> io::Result<UtpSocket> {
        Self::bind_on(addr, None).await
    }

    /// [`UtpSocket::bind`], with the UDP socket bound to a network device
    /// (Linux only, see `NetConfig::bind_device`). Fails when the device
    /// cannot be bound.
    pub async fn bind_on(addr: SocketAddr, device: Option<String>) -> io::Result<UtpSocket> {
        let std_socket = std::net::UdpSocket::bind(addr)?;
        std_socket.set_nonblocking(true)?;
        let local = std_socket.local_addr()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("waypoint-utp".into())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = tx.send(Err(e));
                        return;
                    }
                };
                rt.block_on(async move {
                    let net = crate::net::dial::NetConfig {
                        bind_device: device,
                        ..Default::default()
                    };
                    let bound = UdpSocket::from_std(std_socket)
                        .and_then(|s| crate::net::dial::device_udp(&s, &net).map(|()| s));
                    let socket = match bound {
                        Ok(s) => Arc::new(s),
                        Err(e) => {
                            let _ = tx.send(Err(e));
                            return;
                        }
                    };
                    let shared = Arc::new(Shared {
                        inner: Mutex::new(Inner::default()),
                        notify: Notify::new(),
                        socket,
                        local,
                        start: Instant::now(),
                    });
                    if tx.send(Ok(shared.clone())).is_err() {
                        return;
                    }
                    drive(shared).await;
                });
            })?;
        let shared = rx
            .await
            .map_err(|_| io::Error::other("uTP driver thread failed to start"))??;
        Ok(UtpSocket {
            _guard: Arc::new(HandleGuard(shared.clone())),
            shared,
        })
    }

    /// Local address of the UDP socket.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.shared.local)
    }

    /// Open a stream to `peer`. Fails with `TimedOut` when no answer comes
    /// (about 7 seconds) and `ConnectionRefused` on a RESET.
    pub async fn connect(&self, peer: SocketAddr) -> io::Result<UtpStream> {
        let (stream, syn) = {
            let mut inner = self.shared.lock();
            if inner.closed {
                return Err(io::Error::new(io::ErrorKind::NotConnected, "socket closed"));
            }
            let mut id = random_u64() as u16;
            while inner.conns.contains_key(&(peer, id)) {
                id = id.wrapping_add(1);
            }
            let (conn, syn) = Connection::connect(id, self.shared.now_us(), random_u64());
            let key = (peer, id);
            inner.conns.insert(key, Entry::new(conn));
            let stream = UtpStream {
                shared: self.shared.clone(),
                key,
            };
            (stream, syn)
        };
        // The stream exists before any await, so a cancelled connect cleans up in Drop.
        let _ = self.shared.socket.send_to(&syn, peer).await;
        self.shared.notify.notify_one();
        poll_fn(|cx| {
            let mut inner = self.shared.lock();
            let Some(e) = inner.conns.get_mut(&stream.key) else {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::NotConnected)));
            };
            match e.conn.state() {
                State::SynSent => {
                    e.write_waker = Some(cx.waker().clone());
                    Poll::Pending
                }
                State::Connected | State::Closed => Poll::Ready(Ok(())),
                State::Reset => Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "utp connection reset",
                ))),
                State::TimedOut => Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "utp connect timed out",
                ))),
            }
        })
        .await?;
        Ok(stream)
    }

    /// Wait for an inbound stream.
    pub async fn accept(&self) -> io::Result<(UtpStream, SocketAddr)> {
        poll_fn(|cx| {
            let mut inner = self.shared.lock();
            if let Some(key) = inner.backlog.pop_front() {
                let stream = UtpStream {
                    shared: self.shared.clone(),
                    key,
                };
                return Poll::Ready(Ok((stream, key.0)));
            }
            inner.accept_waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}

/// One uTP connection, used like a `TcpStream`. Shutdown sends FIN; drop
/// closes gracefully in the background.
pub struct UtpStream {
    shared: Arc<Shared>,
    key: Key,
}

impl UtpStream {
    /// Address of the remote end.
    pub fn peer_addr(&self) -> SocketAddr {
        self.key.0
    }

    /// Local address of the UDP socket carrying this stream.
    pub fn local_addr(&self) -> SocketAddr {
        self.shared.local
    }
}

fn state_error(state: State) -> io::Error {
    match state {
        State::Reset => io::Error::new(io::ErrorKind::ConnectionReset, "utp connection reset"),
        State::TimedOut => io::Error::new(io::ErrorKind::TimedOut, "utp connection timed out"),
        _ => io::Error::new(io::ErrorKind::BrokenPipe, "utp stream closed"),
    }
}

impl AsyncRead for UtpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut inner = this.shared.lock();
        let Some(e) = inner.conns.get_mut(&this.key) else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::NotConnected)));
        };
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if e.conn.readable() > 0 {
            let n = e.conn.read(buf.initialize_unfilled());
            buf.advance(n);
            let notify = e.conn.ack_pending();
            drop(inner);
            if notify {
                this.shared.notify.notify_one();
            }
            return Poll::Ready(Ok(()));
        }
        if e.conn.is_eof() || e.conn.is_closed() {
            return Poll::Ready(Ok(()));
        }
        if matches!(e.conn.state(), State::Reset | State::TimedOut) {
            return Poll::Ready(Err(state_error(e.conn.state())));
        }
        e.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for UtpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut inner = this.shared.lock();
        let Some(e) = inner.conns.get_mut(&this.key) else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::NotConnected)));
        };
        match e.conn.state() {
            State::SynSent | State::Connected if !e.conn.is_write_closed() => {}
            State::SynSent | State::Connected => {
                return Poll::Ready(Err(state_error(State::Closed)));
            }
            s => return Poll::Ready(Err(state_error(s))),
        }
        let n = e.conn.write(buf);
        if n > 0 {
            drop(inner);
            this.shared.notify.notify_one();
            return Poll::Ready(Ok(n));
        }
        e.write_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(e) = this.shared.lock().conns.get_mut(&this.key) {
            e.conn.close();
        }
        this.shared.notify.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for UtpStream {
    fn drop(&mut self) {
        if let Some(e) = self.shared.lock().conns.get_mut(&self.key) {
            e.attached = false;
            e.conn.close();
        }
        self.shared.notify.notify_one();
    }
}

/// Handle one datagram under the lock. Replies that do not belong to a
/// connection go into `out`.
fn handle_datagram(
    inner: &mut Inner,
    data: &[u8],
    from: SocketAddr,
    now: u64,
    out: &mut Vec<(SocketAddr, Vec<u8>)>,
) {
    let Ok(p) = Packet::decode(data) else {
        return;
    };
    let id = p.header.connection_id;
    match p.header.packet_type {
        PacketType::Syn => {
            let key = (from, id.wrapping_add(1));
            if let Some(e) = inner.conns.get_mut(&key) {
                e.conn.on_packet(&p, now);
                return;
            }
            let from_same = inner
                .backlog
                .iter()
                .filter(|k| k.0.ip() == from.ip())
                .count();
            if inner.closed
                || inner.backlog.len() >= ACCEPT_BACKLOG
                || (from_same >= BACKLOG_PER_SOURCE && !from.ip().is_loopback())
            {
                out.push((from, reset_for(&p, now)));
                return;
            }
            if let Ok(conn) = Connection::accept(&p, now, random_u64()) {
                inner.conns.insert(key, Entry::new(conn));
                inner.backlog.push_back(key);
                if let Some(w) = inner.accept_waker.take() {
                    w.wake();
                }
            }
        }
        PacketType::Reset => {
            // A RESET may carry either of our two ids.
            let key = if inner.conns.contains_key(&(from, id)) {
                Some((from, id))
            } else {
                inner
                    .conns
                    .iter()
                    .find(|(k, e)| k.0 == from && e.conn.conn_id_send() == id)
                    .map(|(k, _)| *k)
            };
            if let Some(e) = key.and_then(|k| inner.conns.get_mut(&k)) {
                e.conn.on_packet(&p, now);
                e.wake();
            }
        }
        _ => {
            if let Some(e) = inner.conns.get_mut(&(from, id)) {
                e.conn.on_packet(&p, now);
                e.wake();
            } else {
                out.push((from, reset_for(&p, now)));
            }
        }
    }
}

/// Run timers, collect packets to send, drop finished connections. Returns
/// the next timer deadline, or `None` when the driver should stop.
fn service(
    inner: &mut Inner,
    now: u64,
    out: &mut Vec<(SocketAddr, Vec<u8>)>,
) -> Option<Option<u64>> {
    if inner.closed {
        // Nobody can accept any more: close what is still waiting.
        for key in inner.backlog.drain(..) {
            if let Some(e) = inner.conns.get_mut(&key) {
                e.attached = false;
                e.conn.close();
            }
        }
    }
    let mut deadline: Option<u64> = None;
    for (key, e) in inner.conns.iter_mut() {
        if e.conn.next_timeout(now).is_some_and(|t| t <= now) {
            e.conn.on_timeout(now);
            e.wake();
        }
        let room_before = e.conn.send_capacity();
        while let Some(p) = e.conn.poll_transmit(now) {
            out.push((key.0, p));
        }
        if e.write_waker.is_some() && (e.conn.send_capacity() > room_before || e.conn.is_done()) {
            e.wake();
        }
        if let Some(t) = e.conn.next_timeout(now) {
            deadline = Some(deadline.map_or(t, |d| d.min(t)));
        }
    }
    // A detached connection goes once it has ended, or once our FIN is
    // acknowledged and a linger period passed (so late packets from the peer
    // are still answered instead of reset).
    for e in inner.conns.values_mut() {
        if !e.attached && e.detached_us.is_none() {
            e.detached_us = Some(now);
        }
    }
    inner.conns.retain(|_, e| {
        let Some(at) = e.detached_us else {
            return true;
        };
        let ended = matches!(
            e.conn.state(),
            State::Closed | State::Reset | State::TimedOut
        );
        let lingered = e.conn.is_done() && now.saturating_sub(at) >= LINGER_US;
        if e.conn.is_done() && !lingered {
            let t = at + LINGER_US;
            deadline = Some(deadline.map_or(t, |d| d.min(t)));
        }
        !(ended || lingered)
    });
    if inner.closed && inner.conns.is_empty() {
        return None;
    }
    Some(deadline)
}

enum Event {
    Datagram(io::Result<(usize, SocketAddr)>),
    Wake,
}

/// Sends one datagram. A full send buffer is waited out instead of counted
/// as loss: macOS and the BSDs answer a burst with `ENOBUFS` rather than
/// blocking (their default UDP send buffer is about 9 KiB), and dropping
/// those packets made every burst look like heavy loss, so the window
/// collapsed and connections timed out. Other errors (unreachable hosts)
/// behave like packet loss.
async fn send_datagram(socket: &UdpSocket, p: &[u8], addr: SocketAddr) {
    for attempt in 0..SEND_RETRIES {
        match socket.send_to(p, addr).await {
            Ok(_) => return,
            Err(e) if buffer_full(&e) => {
                tokio::time::sleep(Duration::from_micros(200u64 << attempt.min(6))).await;
            }
            Err(_) => return,
        }
    }
}

/// `ENOBUFS` (55 on macOS and the BSDs, 105 on Linux, `WSAENOBUFS` 10055 on
/// Windows) or anything else that says the send buffer is full.
fn buffer_full(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(55 | 105 | 10055))
        || matches!(
            e.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::OutOfMemory
        )
}

async fn drive(shared: Arc<Shared>) {
    let socket = shared.socket.clone();
    let mut buf = vec![0u8; DATAGRAM_MAX];
    let mut out: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
    loop {
        let deadline = {
            let mut inner = shared.lock();
            match service(&mut inner, shared.now_us(), &mut out) {
                Some(d) => d,
                None => return,
            }
        };
        for (addr, p) in out.drain(..) {
            send_datagram(&socket, &p, addr).await;
        }
        let sleep_until = deadline
            .map(|us| shared.start + Duration::from_micros(us))
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(3600));
        let event = tokio::select! {
            r = socket.recv_from(&mut buf) => Event::Datagram(r),
            _ = shared.notify.notified() => Event::Wake,
            _ = tokio::time::sleep_until(sleep_until.into()) => Event::Wake,
        };
        if let Event::Datagram(first) = event {
            let mut inner = shared.lock();
            let now = shared.now_us();
            if let Ok((n, from)) = first {
                handle_datagram(&mut inner, buf.get(..n).unwrap_or(&[]), from, now, &mut out);
            }
            // Drain what else is queued. On Windows an ICMP port unreachable
            // surfaces as a ConnectionReset error here; it is skipped.
            for _ in 0..RECV_BATCH {
                match socket.try_recv_from(&mut buf) {
                    Ok((n, from)) => handle_datagram(
                        &mut inner,
                        buf.get(..n).unwrap_or(&[]),
                        from,
                        now,
                        &mut out,
                    ),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => continue,
                }
            }
        }
    }
}
