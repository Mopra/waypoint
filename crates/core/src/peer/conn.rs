//! Edge: one task per peer connection.
//!
//! Works over any byte stream ([`PeerStream`]): TCP, uTP, either one carrying
//! MSE RC4. The handshakes ([`outbound`], [`inbound`]) run first and return an
//! [`Established`] connection; [`run`] then drives the message loop until the
//! peer goes away or the torrent closes it.
//!
//! The connection talks to its torrent through bounded channels: decoded
//! [`PeerEvent`]s go up (the connection waits when the torrent is busy), and
//! [`PeerCmd`]s come down (the torrent never waits on a peer; it uses
//! `try_send` and drops a peer whose queue is full). Requests from the peer are
//! served here, straight from storage, so block uploads never pass through the
//! torrent task. A second task per connection owns the write half: it batches
//! frames, reads requested blocks from disk, applies the upload rate limit and
//! encrypts.

use std::collections::HashSet;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::mpsc;

use super::ext::{EXT_HANDSHAKE_ID, ExtHandshake, MetadataMsg, OUR_UT_METADATA, OUR_UT_PEX, Pex};
use super::mse::{self, EncryptionPolicy, Initiator, MseError, Rc4, Receiver};
use super::{BlockRef, Decoder, HANDSHAKE_LEN, Handshake, Message, PeerError};
use crate::id::{InfoHash, PeerId};
use crate::limits;
use crate::net::rate::{RateMeter, TokenBucket};
use crate::pieces::{Bitfield, PeerKey};
use crate::storage::disk::Storage;

/// An inbound stream must send its first 20 bytes within this time.
const FIRST_BYTES_TIMEOUT: Duration = Duration::from_secs(5);
/// Blocks we never asked for (or cancelled long ago) tolerated from a peer.
const UNSOLICITED_MAX: u32 = 32;
/// Bytes read from the socket at once.
const READ_CHUNK: usize = 64 * 1024;
/// Frames queued for the writer task.
const WRITE_QUEUE: usize = 512;
/// Items the writer takes in one batch (one disk job, one socket write).
const WRITE_BATCH: usize = 64;
/// How often the connection checks its timers.
const TICK: Duration = Duration::from_secs(5);
/// Cancelled block entries remembered before the set is cleared.
const CANCELLED_MAX: usize = 1024;

/// Any stream a peer connection can run over.
pub trait PeerStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> PeerStream for T {}

/// A boxed peer stream.
pub type BoxStream = Box<dyn PeerStream>;

/// Milliseconds since a fixed start, the time base handed to pure code.
#[derive(Debug, Clone, Copy)]
pub struct Clock(Instant);

impl Clock {
    /// A clock starting now.
    pub fn new() -> Self {
        Self(Instant::now())
    }

    /// Milliseconds since the clock started.
    pub fn now_ms(&self) -> u64 {
        u64::try_from(self.0.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

impl Default for Clock {
    fn default() -> Self {
        Self::new()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Session wide rate limits, one token bucket per direction, shared by every
/// connection over TCP and uTP.
#[derive(Debug)]
pub struct RateLimits {
    clock: Clock,
    down: Mutex<TokenBucket>,
    up: Mutex<TokenBucket>,
}

impl RateLimits {
    /// Limits in bytes per second, 0 for unlimited.
    pub fn new(clock: Clock, down: u64, up: u64) -> Self {
        let now = clock.now_ms();
        Self {
            clock,
            down: Mutex::new(TokenBucket::new(down, now)),
            up: Mutex::new(TokenBucket::new(up, now)),
        }
    }

    /// Changes both limits now.
    pub fn set(&self, down: u64, up: u64) {
        let now = self.clock.now_ms();
        lock(&self.down).set_rate(down, now);
        lock(&self.up).set_rate(up, now);
    }

    /// Takes `n` bytes of the upload (`up`) or download bucket now, or says
    /// how many milliseconds to wait.
    fn try_take(&self, up: bool, n: u64) -> Result<(), u64> {
        let bucket = if up { &self.up } else { &self.down };
        lock(bucket).try_take(n, self.clock.now_ms())
    }

    async fn take(&self, up: bool, n: u64) {
        let bucket = if up { &self.up } else { &self.down };
        loop {
            let r = lock(bucket).try_take(n, self.clock.now_ms());
            match r {
                Ok(()) => return,
                Err(ms) => tokio::time::sleep(Duration::from_millis(ms.clamp(1, 1000))).await,
            }
        }
    }
}

/// Transfer meters of one connection, read by the torrent for choking and status.
#[derive(Debug, Default)]
pub struct ConnStats {
    inner: Mutex<StatsInner>,
}

#[derive(Debug, Default)]
struct StatsInner {
    down: RateMeter,
    up: RateMeter,
}

impl ConnStats {
    /// `(download rate, upload rate)` in bytes per second at `now_ms`.
    pub fn rates(&self, now_ms: u64) -> (u64, u64) {
        let s = lock(&self.inner);
        (s.down.rate(now_ms), s.up.rate(now_ms))
    }

    /// `(downloaded, uploaded)` payload bytes in total.
    pub fn totals(&self) -> (u64, u64) {
        let s = lock(&self.inner);
        (s.down.total(), s.up.total())
    }

    fn record(&self, up: bool, bytes: u64, now_ms: u64) {
        let mut s = lock(&self.inner);
        if up {
            s.up.record(bytes, now_ms);
        } else {
            s.down.record(bytes, now_ms);
        }
    }
}

/// What a connection needs to serve requests: the torrent's storage and its
/// verified pieces. Shared by every connection of one torrent.
#[derive(Debug, Default)]
pub struct ServeState {
    /// Storage, `None` while a magnet has no metadata.
    pub storage: RwLock<Option<Arc<Storage>>>,
    /// Verified pieces.
    pub have: RwLock<Bitfield>,
}

impl ServeState {
    fn storage(&self) -> Option<Arc<Storage>> {
        self.storage
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Checks a request: at most one block long, inside the piece, and for
    /// a piece we hold.
    fn check(&self, b: &BlockRef) -> RequestCheck {
        if b.length == 0 || b.length > limits::BLOCK_SIZE {
            return RequestCheck::Invalid;
        }
        let Some(storage) = self.storage() else {
            return RequestCheck::NotHeld;
        };
        let size = storage.layout().piece_size(b.index);
        if u64::from(b.begin) + u64::from(b.length) > u64::from(size) {
            return RequestCheck::Invalid;
        }
        let have = self.have.read().unwrap_or_else(PoisonError::into_inner);
        if have.has(b.index) {
            RequestCheck::Valid
        } else {
            RequestCheck::NotHeld
        }
    }
}

/// Outcome of [`ServeState::check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestCheck {
    /// Serve it.
    Valid,
    /// A piece we do not hold (any more): ignored.
    NotHeld,
    /// Malformed: the peer is dropped.
    Invalid,
}

/// Which transport a connection runs over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// TCP.
    Tcp,
    /// uTP (BEP 29).
    Utp,
}

/// A connection after both handshakes.
pub struct Established {
    /// The stream.
    pub stream: BoxStream,
    /// Remote address.
    pub addr: SocketAddr,
    /// The peer connected to us.
    pub incoming: bool,
    /// Transport.
    pub transport: Transport,
    /// The torrent.
    pub info_hash: InfoHash,
    /// The peer's id.
    pub peer_id: PeerId,
    /// The peer speaks the extension protocol (BEP 10).
    pub extensions: bool,
    /// The peer runs a DHT node (BEP 5).
    pub dht: bool,
    /// Cipher for what we send, `None` for plaintext.
    pub encrypt: Option<Rc4>,
    /// Cipher for what we receive, `None` for plaintext.
    pub decrypt: Option<Rc4>,
    /// Decrypted bytes received after the peer's handshake.
    pub leftover: Vec<u8>,
}

impl Established {
    /// True when the stream is RC4 encrypted.
    pub fn encrypted(&self) -> bool {
        self.encrypt.is_some()
    }
}

impl fmt::Debug for Established {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Established")
            .field("addr", &self.addr)
            .field("incoming", &self.incoming)
            .field("transport", &self.transport)
            .field("encrypted", &self.encrypted())
            .finish_non_exhaustive()
    }
}

/// Why a handshake failed.
#[derive(Debug)]
pub enum HandshakeError {
    /// Socket error or the peer closed.
    Io(io::Error),
    /// The handshakes took longer than `limits::HANDSHAKE_TIMEOUT`.
    Timeout,
    /// The MSE handshake failed.
    Mse(MseError),
    /// A plaintext handshake while encryption is required.
    PlaintextRefused,
    /// Not a BitTorrent handshake.
    Bad(PeerError),
    /// The peer answered for another torrent.
    WrongInfoHash,
    /// No torrent of ours matches.
    UnknownInfoHash,
}

impl HandshakeError {
    /// A short, stable name of the cause, for counting failures.
    pub fn cause(&self) -> &'static str {
        match self {
            Self::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof => "closed by peer",
            Self::Io(e) if e.kind() == io::ErrorKind::TimedOut => "connect timeout",
            Self::Io(e) if e.kind() == io::ErrorKind::ConnectionRefused => "connection refused",
            Self::Io(_) => "network error",
            Self::Timeout => "handshake timeout",
            Self::Mse(MseError::PlaintextNotAllowed | MseError::NoCommonMethod) => {
                "encryption mismatch"
            }
            Self::Mse(_) => "encryption handshake failed",
            Self::PlaintextRefused => "plaintext refused",
            Self::Bad(_) => "not BitTorrent",
            Self::WrongInfoHash => "wrong torrent",
            Self::UnknownInfoHash => "unknown torrent",
        }
    }
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "handshake: {e}"),
            Self::Mse(e) => write!(f, "handshake: {e}"),
            Self::Bad(e) => write!(f, "handshake: {e}"),
            other => write!(f, "handshake: {}", other.cause()),
        }
    }
}

impl std::error::Error for HandshakeError {}

impl From<io::Error> for HandshakeError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<MseError> for HandshakeError {
    fn from(e: MseError) -> Self {
        Self::Mse(e)
    }
}

fn random128() -> io::Result<[u8; 128]> {
    let mut r = [0u8; 128];
    getrandom::fill(&mut r).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(r)
}

async fn read_some(stream: &mut BoxStream, buf: &mut Vec<u8>) -> Result<(), HandshakeError> {
    let mut chunk = [0u8; 4096];
    let n = stream.read(&mut chunk).await?;
    if n == 0 {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
    }
    buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
    Ok(())
}

/// Reads until `buf` holds a whole BitTorrent handshake, decrypting new bytes
/// with `decrypt`, then splits it off. Returns the handshake and the rest.
async fn read_handshake(
    stream: &mut BoxStream,
    mut buf: Vec<u8>,
    decrypt: &mut Option<Rc4>,
) -> Result<(Handshake, Vec<u8>), HandshakeError> {
    while buf.len() < HANDSHAKE_LEN {
        let start = buf.len();
        read_some(stream, &mut buf).await?;
        if let (Some(c), Some(new)) = (decrypt.as_mut(), buf.get_mut(start..)) {
            c.apply(new);
        }
    }
    let hs = Handshake::decode(&buf).map_err(HandshakeError::Bad)?;
    Ok((hs, buf.split_off(HANDSHAKE_LEN)))
}

async fn send(
    stream: &mut BoxStream,
    encrypt: &mut Option<Rc4>,
    bytes: &[u8],
) -> Result<(), HandshakeError> {
    let mut out = bytes.to_vec();
    if let Some(c) = encrypt.as_mut() {
        c.apply(&mut out);
    }
    stream.write_all(&out).await?;
    Ok(())
}

/// What we put in our own handshake.
#[derive(Debug, Clone, Copy)]
pub struct Ours {
    /// Our peer id.
    pub peer_id: PeerId,
    /// Set the DHT bit.
    pub dht: bool,
}

/// Outbound handshakes on a fresh stream: MSE as initiator when `mse` is
/// set (the BitTorrent handshake rides in its initial payload), then the
/// BitTorrent handshake and the info hash check. Runs within
/// [`limits::HANDSHAKE_TIMEOUT`].
pub async fn outbound(
    stream: BoxStream,
    addr: SocketAddr,
    transport: Transport,
    info_hash: InfoHash,
    ours: Ours,
    mse: Option<EncryptionPolicy>,
) -> Result<Established, HandshakeError> {
    tokio::time::timeout(
        limits::HANDSHAKE_TIMEOUT,
        outbound_inner(stream, addr, transport, info_hash, ours, mse),
    )
    .await
    .map_err(|_| HandshakeError::Timeout)?
}

async fn outbound_inner(
    mut stream: BoxStream,
    addr: SocketAddr,
    transport: Transport,
    info_hash: InfoHash,
    ours: Ours,
    mse: Option<EncryptionPolicy>,
) -> Result<Established, HandshakeError> {
    let our_hs = Handshake::new(info_hash, ours.peer_id, true, ours.dht).encode();
    let (encrypt, mut decrypt, buf) = match mse {
        Some(policy) => {
            let mut init = Initiator::new(info_hash, policy, &random128()?, our_hs.to_vec());
            stream.write_all(&init.start()).await?;
            let mut chunk = vec![0u8; 4096];
            loop {
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
                }
                let p = init.feed(chunk.get(..n).unwrap_or_default())?;
                if !p.send.is_empty() {
                    stream.write_all(&p.send).await?;
                }
                if let Some(est) = p.done {
                    break (est.encrypt, est.decrypt, est.leftover);
                }
            }
        }
        None => {
            stream.write_all(&our_hs).await?;
            (None, None, Vec::new())
        }
    };
    let (hs, leftover) = read_handshake(&mut stream, buf, &mut decrypt).await?;
    if hs.info_hash != info_hash {
        return Err(HandshakeError::WrongInfoHash);
    }
    Ok(Established {
        stream,
        addr,
        incoming: false,
        transport,
        info_hash,
        peer_id: hs.peer_id,
        extensions: hs.supports_extensions(),
        dht: hs.supports_dht(),
        encrypt,
        decrypt,
        leftover,
    })
}

/// Inbound handshakes: tells plaintext from MSE by the first bytes, refuses
/// plaintext under `Require`, runs the MSE receiver against `known`, checks
/// the BitTorrent handshake and answers with ours. Runs within
/// [`limits::HANDSHAKE_TIMEOUT`].
pub async fn inbound(
    stream: BoxStream,
    addr: SocketAddr,
    transport: Transport,
    known: Vec<InfoHash>,
    ours: Ours,
    policy: EncryptionPolicy,
) -> Result<Established, HandshakeError> {
    tokio::time::timeout(
        limits::HANDSHAKE_TIMEOUT,
        inbound_inner(stream, addr, transport, known, ours, policy),
    )
    .await
    .map_err(|_| HandshakeError::Timeout)?
}

async fn inbound_inner(
    mut stream: BoxStream,
    addr: SocketAddr,
    transport: Transport,
    known: Vec<InfoHash>,
    ours: Ours,
    policy: EncryptionPolicy,
) -> Result<Established, HandshakeError> {
    let mut buf = Vec::new();
    // A stream that says nothing gives its handshake slot back early.
    tokio::time::timeout(FIRST_BYTES_TIMEOUT, async {
        while buf.len() < 20 {
            read_some(&mut stream, &mut buf).await?;
        }
        Ok::<(), HandshakeError>(())
    })
    .await
    .map_err(|_| HandshakeError::Timeout)??;
    let (mut encrypt, mut decrypt, start, expect) = if mse::is_plaintext_handshake(&buf) {
        if policy == EncryptionPolicy::Require {
            return Err(HandshakeError::PlaintextRefused);
        }
        (None, None, buf, None)
    } else {
        let mut rx = Receiver::new(known.clone(), policy, &random128()?);
        let mut input = buf;
        loop {
            let p = rx.feed(&input)?;
            if !p.send.is_empty() {
                stream.write_all(&p.send).await?;
            }
            if let Some(est) = p.done {
                let mut start = est.initial_payload;
                start.extend_from_slice(&est.leftover);
                break (est.encrypt, est.decrypt, start, Some(est.info_hash));
            }
            input.clear();
            read_some(&mut stream, &mut input).await?;
        }
    };
    let (hs, leftover) = read_handshake(&mut stream, start, &mut decrypt).await?;
    if !known.contains(&hs.info_hash) {
        return Err(HandshakeError::UnknownInfoHash);
    }
    if expect.is_some_and(|e| e != hs.info_hash) {
        return Err(HandshakeError::WrongInfoHash);
    }
    let reply = Handshake::new(hs.info_hash, ours.peer_id, true, ours.dht).encode();
    send(&mut stream, &mut encrypt, &reply).await?;
    Ok(Established {
        stream,
        addr,
        incoming: true,
        transport,
        info_hash: hs.info_hash,
        peer_id: hs.peer_id,
        extensions: hs.supports_extensions(),
        dht: hs.supports_dht(),
        encrypt,
        decrypt,
        leftover,
    })
}

/// A message from a connection to its torrent.
#[derive(Debug)]
pub enum PeerEvent {
    /// The peer chokes us; it dropped our requests.
    Choke,
    /// The peer unchokes us.
    Unchoke,
    /// The peer wants our pieces.
    Interested,
    /// The peer no longer wants our pieces.
    NotInterested,
    /// The peer has one more piece.
    Have(u32),
    /// The peer's bitfield, raw (checked by the torrent against the piece count).
    Bitfield(Vec<u8>),
    /// A block of data.
    Block {
        /// Piece index.
        index: u32,
        /// Offset in the piece.
        begin: u32,
        /// Bytes.
        data: Vec<u8>,
    },
    /// The peer's extension handshake.
    ExtHandshake(ExtHandshake),
    /// A ut_metadata message.
    Metadata(MetadataMsg),
    /// A ut_pex message.
    Pex(Pex),
    /// The peer's DHT port.
    Port(u16),
    /// The connection ended.
    Closed(CloseReason),
}

/// A command from the torrent to a connection.
#[derive(Debug)]
pub enum PeerCmd {
    /// Choke the peer: drop its queued requests and say so.
    Choke,
    /// Unchoke the peer.
    Unchoke,
    /// Tell the peer we are interested.
    Interested,
    /// Tell the peer we are not interested.
    NotInterested,
    /// Announce verified pieces.
    Haves(Vec<u32>),
    /// Request blocks.
    Request(Vec<BlockRef>),
    /// Cancel requested blocks.
    Cancel(Vec<BlockRef>),
    /// Send an extension message with the peer's id for it.
    Extended {
        /// The peer's extended message id.
        id: u8,
        /// Payload.
        payload: Vec<u8>,
    },
    /// Close the connection.
    Close,
}

/// Why a connection ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloseReason {
    /// The peer closed the stream.
    Eof,
    /// A socket error.
    Io(String),
    /// Nothing received for `limits::PEER_IDLE_TIMEOUT`.
    Idle,
    /// The peer broke the protocol.
    Protocol(String),
    /// The torrent closed it.
    Closed,
}

impl fmt::Display for CloseReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eof => f.write_str("closed by peer"),
            Self::Io(e) => write!(f, "network error: {e}"),
            Self::Idle => f.write_str("idle"),
            Self::Protocol(e) => write!(f, "protocol error: {e}"),
            Self::Closed => f.write_str("closed"),
        }
    }
}

/// Everything [`run`] needs besides the established stream.
pub struct ConnCtx {
    /// This connection's key in the torrent.
    pub key: PeerKey,
    /// Events up to the torrent.
    pub events: mpsc::Sender<(PeerKey, PeerEvent)>,
    /// Commands from the torrent.
    pub cmds: mpsc::Receiver<PeerCmd>,
    /// Meters, also read by the torrent.
    pub stats: Arc<ConnStats>,
    /// Storage and verified pieces, for serving.
    pub serve: Arc<ServeState>,
    /// Session rate limits.
    pub limits: Arc<RateLimits>,
    /// Time base.
    pub clock: Clock,
    /// Largest frame accepted (see `peer::max_message_len`).
    pub max_message_len: usize,
    /// Messages sent first: bitfield, extension handshake, port.
    pub first: Vec<Message>,
}

/// State shared by the reader and the writer task of one connection.
struct Link {
    /// Bumped on every choke; queued uploads from an older generation are dropped.
    choke_gen: AtomicU64,
    cancelled: Mutex<HashSet<BlockRef>>,
    last_write_ms: AtomicU64,
}

impl Link {
    /// True when a queued upload was cancelled or made stale by a choke since.
    /// Consumes the cancel mark.
    fn stale(&self, b: &BlockRef, generation: u64) -> bool {
        generation != self.choke_gen.load(Ordering::Relaxed) || lock(&self.cancelled).remove(b)
    }
}

/// The two queues to the writer task. Control frames (requests, haves,
/// chokes, extension messages) always go out before queued uploads, so a low
/// upload cap never holds them back.
struct Outbox {
    frames: mpsc::Sender<Vec<u8>>,
    blocks: mpsc::Sender<(BlockRef, u64)>,
}

impl Outbox {
    async fn frame(&self, bytes: Vec<u8>) -> Result<(), CloseReason> {
        self.frames
            .send(bytes)
            .await
            .map_err(|_| CloseReason::Io("writer stopped".into()))
    }

    async fn message(&self, msg: &Message) -> Result<(), CloseReason> {
        let mut v = Vec::new();
        super::encode(msg, &mut v);
        self.frame(v).await
    }
}

/// Our outstanding requests to the peer, to refuse blocks nobody asked for.
#[derive(Default)]
struct Requests {
    open: HashSet<BlockRef>,
    /// Cancelled, or dropped by the peer's choke: may still arrive in flight.
    late: HashSet<BlockRef>,
    unsolicited: u32,
}

impl Requests {
    fn sent(&mut self, b: BlockRef) {
        self.late.remove(&b);
        self.open.insert(b);
    }

    fn cancelled(&mut self, b: BlockRef) {
        if self.open.remove(&b) {
            if self.late.len() >= CANCELLED_MAX {
                self.late.clear();
            }
            self.late.insert(b);
        }
    }

    fn choked(&mut self) {
        let open: Vec<BlockRef> = self.open.drain().collect();
        for b in open {
            self.open.insert(b);
            self.cancelled(b);
        }
    }

    /// Accounts an arriving block; false when the peer sends too many
    /// blocks we never asked for.
    fn arrived(&mut self, b: &BlockRef) -> bool {
        if self.open.remove(b) || self.late.remove(b) {
            return true;
        }
        self.unsolicited += 1;
        self.unsolicited <= UNSOLICITED_MAX
    }
}

/// Runs the connection until it ends; reports [`PeerEvent::Closed`] last.
pub async fn run(est: Established, mut ctx: ConnCtx) {
    let reason = run_inner(est, &mut ctx).await;
    let _ = ctx.events.send((ctx.key, PeerEvent::Closed(reason))).await;
}

async fn run_inner(est: Established, ctx: &mut ConnCtx) -> CloseReason {
    let Established {
        stream,
        mut decrypt,
        encrypt,
        leftover,
        ..
    } = est;
    let (mut rd, wr) = tokio::io::split(stream);
    let link = Arc::new(Link {
        choke_gen: AtomicU64::new(0),
        cancelled: Mutex::new(HashSet::new()),
        last_write_ms: AtomicU64::new(ctx.clock.now_ms()),
    });
    let (frames_tx, frames_rx) = mpsc::channel(WRITE_QUEUE);
    let (blocks_tx, blocks_rx) = mpsc::channel(WRITE_QUEUE);
    let writer = tokio::spawn(write_loop(
        Writer {
            wr,
            encrypt,
            link: Arc::clone(&link),
            serve: Arc::clone(&ctx.serve),
            limits: Arc::clone(&ctx.limits),
            stats: Arc::clone(&ctx.stats),
            clock: ctx.clock,
            out: Vec::new(),
        },
        frames_rx,
        blocks_rx,
    ));
    let outbox = Outbox {
        frames: frames_tx,
        blocks: blocks_tx,
    };
    let reason = read_loop(&mut rd, &mut decrypt, leftover, ctx, &link, &outbox).await;
    drop(outbox);
    // Let queued frames go out (a final cancel, a choke) before closing, briefly.
    let _ = tokio::time::timeout(Duration::from_secs(2), writer).await;
    reason
}

async fn read_loop(
    rd: &mut ReadHalf<BoxStream>,
    decrypt: &mut Option<Rc4>,
    leftover: Vec<u8>,
    ctx: &mut ConnCtx,
    link: &Link,
    out: &Outbox,
) -> CloseReason {
    let mut decoder = Decoder::new(ctx.max_message_len);
    decoder.push(&leftover);
    let mut am_choking = true;
    let mut requests = Requests::default();
    for m in std::mem::take(&mut ctx.first) {
        if let Err(r) = out.message(&m).await {
            return r;
        }
    }
    let mut last_read = ctx.clock.now_ms();
    let mut buf = vec![0u8; READ_CHUNK];
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        // Drain whole messages already buffered.
        loop {
            match decoder.next() {
                Ok(Some(msg)) => {
                    let r = handle_message(msg, ctx, link, out, am_choking, &mut requests).await;
                    if let Err(r) = r {
                        return r;
                    }
                }
                Ok(None) => break,
                Err(e) if e.is_recoverable() => {}
                Err(e) => return CloseReason::Protocol(e.to_string()),
            }
        }
        tokio::select! {
            biased;
            cmd = ctx.cmds.recv() => {
                let Some(cmd) = cmd else { return CloseReason::Closed };
                if let Err(r) = handle_cmd(cmd, link, out, &mut am_choking, &mut requests).await {
                    return r;
                }
            }
            n = rd.read(&mut buf) => {
                let n = match n {
                    Ok(0) => return CloseReason::Eof,
                    Ok(n) => n,
                    Err(e) => return CloseReason::Io(e.to_string()),
                };
                let Some(got) = buf.get_mut(..n) else { return CloseReason::Eof };
                if let Some(c) = decrypt.as_mut() {
                    c.apply(got);
                }
                decoder.push(got);
                last_read = ctx.clock.now_ms();
                ctx.limits.take(false, n as u64).await;
            }
            _ = tick.tick() => {
                let now = ctx.clock.now_ms();
                if now.saturating_sub(last_read) > ms(limits::PEER_IDLE_TIMEOUT) {
                    return CloseReason::Idle;
                }
                let wrote = link.last_write_ms.load(Ordering::Relaxed);
                if now.saturating_sub(wrote) > ms(limits::KEEPALIVE_INTERVAL)
                    && let Err(r) = out.message(&Message::KeepAlive).await
                {
                    return r;
                }
            }
        }
    }
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

async fn handle_cmd(
    cmd: PeerCmd,
    link: &Link,
    out: &Outbox,
    am_choking: &mut bool,
    requests: &mut Requests,
) -> Result<(), CloseReason> {
    let msgs: Vec<Message> = match cmd {
        PeerCmd::Choke => {
            if *am_choking {
                return Ok(());
            }
            *am_choking = true;
            link.choke_gen.fetch_add(1, Ordering::Relaxed);
            vec![Message::Choke]
        }
        PeerCmd::Unchoke => {
            if !*am_choking {
                return Ok(());
            }
            *am_choking = false;
            vec![Message::Unchoke]
        }
        PeerCmd::Interested => vec![Message::Interested],
        PeerCmd::NotInterested => vec![Message::NotInterested],
        PeerCmd::Haves(v) => v.into_iter().map(Message::Have).collect(),
        PeerCmd::Request(v) => {
            for b in &v {
                requests.sent(*b);
            }
            v.into_iter().map(Message::Request).collect()
        }
        PeerCmd::Cancel(v) => {
            for b in &v {
                requests.cancelled(*b);
            }
            v.into_iter().map(Message::Cancel).collect()
        }
        PeerCmd::Extended { id, payload } => vec![Message::Extended { id, payload }],
        PeerCmd::Close => return Err(CloseReason::Closed),
    };
    let mut bytes = Vec::new();
    for m in &msgs {
        super::encode(m, &mut bytes);
    }
    out.frame(bytes).await
}

async fn handle_message(
    msg: Message,
    ctx: &ConnCtx,
    link: &Link,
    out: &Outbox,
    am_choking: bool,
    requests: &mut Requests,
) -> Result<(), CloseReason> {
    let ev = match msg {
        Message::KeepAlive => return Ok(()),
        Message::Choke => {
            requests.choked();
            PeerEvent::Choke
        }
        Message::Unchoke => PeerEvent::Unchoke,
        Message::Interested => PeerEvent::Interested,
        Message::NotInterested => PeerEvent::NotInterested,
        Message::Have(i) => PeerEvent::Have(i),
        Message::Bitfield(b) => PeerEvent::Bitfield(b),
        Message::Request(b) => {
            match ctx.serve.check(&b) {
                RequestCheck::Valid => {}
                // A piece we lost (a recheck, say): ignore, the peer did nothing wrong.
                RequestCheck::NotHeld => return Ok(()),
                RequestCheck::Invalid => {
                    return Err(CloseReason::Protocol(format!(
                        "bad request for piece {} at {} length {}",
                        b.index, b.begin, b.length
                    )));
                }
            }
            if !am_choking {
                lock(&link.cancelled).remove(&b);
                let generation = link.choke_gen.load(Ordering::Relaxed);
                out.blocks
                    .send((b, generation))
                    .await
                    .map_err(|_| CloseReason::Io("writer stopped".into()))?;
            }
            return Ok(());
        }
        Message::Cancel(b) => {
            let mut c = lock(&link.cancelled);
            if c.len() >= CANCELLED_MAX {
                c.clear();
            }
            c.insert(b);
            return Ok(());
        }
        Message::Piece { index, begin, data } => {
            let length = u32::try_from(data.len()).unwrap_or(u32::MAX);
            if length > limits::BLOCK_SIZE {
                return Err(CloseReason::Protocol(format!(
                    "block of {length} bytes is larger than {}",
                    limits::BLOCK_SIZE
                )));
            }
            let b = BlockRef {
                index,
                begin,
                length,
            };
            if !requests.arrived(&b) {
                return Err(CloseReason::Protocol(
                    "too many blocks we did not request".into(),
                ));
            }
            ctx.stats
                .record(false, data.len() as u64, ctx.clock.now_ms());
            PeerEvent::Block { index, begin, data }
        }
        Message::Port(p) => PeerEvent::Port(p),
        Message::Extended { id, payload } => match id {
            EXT_HANDSHAKE_ID => match ExtHandshake::decode(&payload) {
                Ok(h) => PeerEvent::ExtHandshake(h),
                Err(_) => return Ok(()),
            },
            OUR_UT_METADATA => match MetadataMsg::decode(&payload) {
                Ok(m) => PeerEvent::Metadata(m),
                Err(_) => return Ok(()),
            },
            OUR_UT_PEX => match Pex::decode(&payload) {
                Ok(p) => PeerEvent::Pex(p),
                Err(_) => return Ok(()),
            },
            _ => return Ok(()),
        },
    };
    ctx.events
        .send((ctx.key, ev))
        .await
        .map_err(|_| CloseReason::Closed)
}

/// The writer task's state: the write half, the cipher and what it needs to
/// serve blocks.
struct Writer {
    wr: WriteHalf<BoxStream>,
    encrypt: Option<Rc4>,
    link: Arc<Link>,
    serve: Arc<ServeState>,
    limits: Arc<RateLimits>,
    stats: Arc<ConnStats>,
    clock: Clock,
    /// Bytes to send, reused between batches.
    out: Vec<u8>,
}

impl Writer {
    async fn flush(&mut self) -> io::Result<()> {
        flush(&mut self.wr, &mut self.encrypt, &mut self.out).await?;
        self.link
            .last_write_ms
            .store(self.clock.now_ms(), Ordering::Relaxed);
        Ok(())
    }

    fn put_block(&mut self, b: BlockRef, data: Vec<u8>) {
        super::encode(
            &Message::Piece {
                index: b.index,
                begin: b.begin,
                data,
            },
            &mut self.out,
        );
        self.stats
            .record(true, u64::from(b.length), self.clock.now_ms());
    }
}

/// Sends control frames as they come and uploads in between. Unlimited:
/// queued blocks are read from disk in one job per batch. Rate limited: one
/// block at a time, and while it waits for tokens new frames still go out;
/// the block is checked again for a cancel or a choke after the wait.
async fn write_loop(
    mut w: Writer,
    mut frames: mpsc::Receiver<Vec<u8>>,
    mut blocks: mpsc::Receiver<(BlockRef, u64)>,
) -> io::Result<()> {
    let mut pending: std::collections::VecDeque<(BlockRef, u64)> = Default::default();
    let mut frames_open = true;
    loop {
        if pending.is_empty() {
            tokio::select! {
                biased;
                f = frames.recv(), if frames_open => match f {
                    Some(f) => w.out.extend_from_slice(&f),
                    None => frames_open = false,
                },
                b = blocks.recv() => match b {
                    Some(b) => pending.push_back(b),
                    None if !frames_open => break,
                    None => {}
                },
            }
            if !frames_open && pending.is_empty() && blocks.is_closed() && blocks.is_empty() {
                break;
            }
        }
        while let Ok(f) = frames.try_recv() {
            w.out.extend_from_slice(&f);
        }
        while pending.len() < WRITE_BATCH {
            match blocks.try_recv() {
                Ok(b) => pending.push_back(b),
                Err(_) => break,
            }
        }
        pending.retain(|(b, g)| !w.link.stale(b, *g));
        let limited = lock(&w.limits.up).rate() > 0;
        if limited {
            if let Some((b, g)) = pending.pop_front() {
                w.flush().await?;
                // Wait for tokens, letting control frames through meanwhile.
                loop {
                    match w.limits.try_take(true, u64::from(b.length)) {
                        Ok(()) => break,
                        Err(wait) => {
                            let sleep =
                                tokio::time::sleep(Duration::from_millis(wait.clamp(1, 1000)));
                            tokio::select! {
                                () = sleep => {}
                                Some(f) = frames.recv(), if frames_open => {
                                    w.out.extend_from_slice(&f);
                                    w.flush().await?;
                                }
                            }
                        }
                    }
                }
                if w.link.stale(&b, g) {
                    continue;
                }
                let mut got = read_blocks(&w.serve, vec![b]).await?;
                if let Some((b, data)) = got.pop() {
                    w.put_block(b, data);
                }
            }
        } else if !pending.is_empty() {
            let batch: Vec<BlockRef> = pending.drain(..).map(|(b, _)| b).collect();
            for (b, data) in read_blocks(&w.serve, batch).await? {
                w.put_block(b, data);
            }
        }
        w.flush().await?;
    }
    w.flush().await?;
    let _ = w.wr.shutdown().await;
    Ok(())
}

async fn flush(
    wr: &mut WriteHalf<BoxStream>,
    encrypt: &mut Option<Rc4>,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    if out.is_empty() {
        return Ok(());
    }
    if let Some(c) = encrypt.as_mut() {
        c.apply(out);
    }
    wr.write_all(out).await?;
    out.clear();
    Ok(())
}

async fn read_blocks(
    serve: &ServeState,
    blocks: Vec<BlockRef>,
) -> io::Result<Vec<(BlockRef, Vec<u8>)>> {
    if blocks.is_empty() {
        return Ok(Vec::new());
    }
    let storage = serve
        .storage()
        .ok_or_else(|| io::Error::other("no storage"))?;
    tokio::task::spawn_blocking(move || {
        blocks
            .into_iter()
            .map(|b| Ok((b, storage.read(b.index, b.begin, b.length)?)))
            .collect::<io::Result<Vec<_>>>()
    })
    .await
    .map_err(io::Error::other)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Layout;
    use crate::storage::disk::StorageParams;
    use crate::testkit::{Rng, TorrentBuilder};

    /// A seeding ServeState for a one file torrent of `len` bytes in `dir`.
    fn serving(dir: &std::path::Path, len: usize) -> Arc<ServeState> {
        let built = TorrentBuilder::single("w.bin", Rng::new(3).bytes(len))
            .piece_length(16 * 1024)
            .build();
        let files: Vec<(Vec<String>, u64)> = built
            .files
            .iter()
            .map(|(p, d)| (p.clone(), d.len() as u64))
            .collect();
        let layout = Layout::new(&files, built.piece_length).unwrap();
        let storage = Storage::open(StorageParams::new(dir, dir, built.info_hash), layout).unwrap();
        let count = u32::try_from(built.pieces.len()).unwrap();
        for i in 0..count {
            let start = i as usize * 16 * 1024;
            let end = (start + 16 * 1024).min(len);
            storage.write_piece(i, &built.data[start..end]).unwrap();
        }
        let serve = ServeState::default();
        *serve.storage.write().unwrap() = Some(Arc::new(storage));
        *serve.have.write().unwrap() = Bitfield::full(count);
        Arc::new(serve)
    }

    #[tokio::test]
    async fn control_frames_pass_rate_limited_uploads() {
        let dir = std::env::temp_dir().join(format!("wp-conn-writer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let serve = serving(&dir, 10 * 16 * 1024);
        let clock = Clock::new();
        // 1 KiB/s: ten 16 KiB blocks would take minutes.
        let limits = Arc::new(RateLimits::new(clock, 0, 1024));
        let (ours, mut theirs) = tokio::io::duplex(1 << 20);
        let boxed: BoxStream = Box::new(ours);
        let (_rd, wr) = tokio::io::split(boxed);
        let link = Arc::new(Link {
            choke_gen: AtomicU64::new(0),
            cancelled: Mutex::new(HashSet::new()),
            last_write_ms: AtomicU64::new(0),
        });
        let (frames_tx, frames_rx) = mpsc::channel(16);
        let (blocks_tx, blocks_rx) = mpsc::channel(16);
        let writer = tokio::spawn(write_loop(
            Writer {
                wr,
                encrypt: None,
                link,
                serve,
                limits,
                stats: Arc::new(ConnStats::default()),
                clock,
                out: Vec::new(),
            },
            frames_rx,
            blocks_rx,
        ));
        for i in 0..10 {
            let b = BlockRef {
                index: i,
                begin: 0,
                length: 16 * 1024,
            };
            blocks_tx.send((b, 0)).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut have = Vec::new();
        super::super::encode(&Message::Have(7), &mut have);
        frames_tx.send(have.clone()).await.unwrap();
        // Read until the Have frame shows up; at most one block may come first.
        let mut got = Vec::new();
        let found = tokio::time::timeout(Duration::from_secs(2), async {
            let mut buf = [0u8; 4096];
            loop {
                let n = theirs.read(&mut buf).await.unwrap();
                got.extend_from_slice(&buf[..n]);
                if got.windows(have.len()).any(|w| w == have.as_slice()) {
                    return;
                }
            }
        })
        .await;
        assert!(found.is_ok(), "the Have frame waited behind uploads");
        assert!(got.len() < 2 * (16 * 1024 + 13) + have.len());
        writer.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unrequested_blocks_are_counted() {
        let b = |i| BlockRef {
            index: i,
            begin: 0,
            length: 16,
        };
        let mut r = Requests::default();
        r.sent(b(1));
        r.sent(b(2));
        r.cancelled(b(2));
        assert!(r.arrived(&b(1)));
        assert!(r.arrived(&b(2)), "a cancelled block may still arrive");
        r.sent(b(3));
        r.choked();
        assert!(r.arrived(&b(3)), "in flight when the peer choked");
        for _ in 0..UNSOLICITED_MAX {
            assert!(r.arrived(&b(99)));
        }
        assert!(!r.arrived(&b(99)));
    }
}
