//! Pure: uTP (BEP 29) packet codec, LEDBAT congestion control and the connection state machine.
//!
//! Every packet starts with a 20 byte header, all integers big endian:
//!
//! ```text
//! 0       4       8               16              24              32
//! +-------+-------+---------------+---------------+---------------+
//! | type  | ver   | extension     | connection_id                 |
//! +-------+-------+---------------+---------------+---------------+
//! | timestamp_microseconds                                        |
//! +---------------+---------------+---------------+---------------+
//! | timestamp_difference_microseconds                             |
//! +---------------+---------------+---------------+---------------+
//! | wnd_size                                                      |
//! +---------------+---------------+---------------+---------------+
//! | seq_nr                        | ack_nr                        |
//! +---------------+---------------+---------------+---------------+
//! ```
//!
//! The header is followed by a chain of extensions (`next type`, `len`,
//! `len` bytes) and then the payload. Extension 1 is the selective ACK: a bit
//! mask where bit `i` (least significant bit of byte 0 first) acknowledges
//! `ack_nr + 2 + i`.
//!
//! Connection ids: the initiator picks a random `R`, sends the SYN with
//! `connection_id = R`, receives on `R` and sends everything else on `R + 1`.
//! The acceptor receives on `R + 1` and sends on `R`.
//!
//! Time is passed in as microseconds on a monotonic clock of the caller's
//! choice. Randomness is passed in.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

pub mod socket;

use std::collections::{HashMap, VecDeque};
use std::fmt;

/// Protocol version carried in the low nibble of the first byte.
pub const VERSION: u8 = 1;
/// Size of the fixed header.
pub const HEADER_LEN: usize = 20;
/// Largest packet we build, small enough for a 1500 byte MTU with IPv4 and UDP headers.
pub const PACKET_MAX: usize = 1400;
/// Largest payload in one data packet.
pub const PAYLOAD_MAX: usize = PACKET_MAX - HEADER_LEN;
/// Largest datagram we accept for decoding.
pub const DATAGRAM_MAX: usize = 65_535;
/// LEDBAT target queuing delay.
pub const TARGET_DELAY_US: u64 = 100_000;
/// LEDBAT: most the window may grow in one round trip.
pub const MAX_CWND_INCREASE_PER_RTT: f64 = 3000.0;
/// Receive window we advertise, and the cap on buffered received data.
pub const RECV_WINDOW: usize = 1024 * 1024;
/// Cap on bytes the application may queue for sending (unsent plus in flight).
pub const SEND_BUFFER: usize = 1024 * 1024;
/// Lowest retransmission timeout.
pub const RTO_MIN_US: u64 = 500_000;
/// Retransmission timeout before any RTT sample.
pub const RTO_INITIAL_US: u64 = 1_000_000;
/// Highest retransmission timeout after backoff.
pub const RTO_MAX_US: u64 = 30_000_000;

/// Extension chain entries we read before giving up.
const EXTENSIONS_MAX: usize = 8;
/// Packets beyond `ack_nr` we keep in the reorder buffer.
const REORDER_MAX: u16 = 1024;
/// Packets we keep in flight at once (stays below the peer's reorder cap).
const OUTSTANDING_MAX: usize = 1000;
/// Bytes of selective ACK mask we send at most (1024 packets).
const SACK_BYTES_MAX: usize = 128;
/// Consecutive timeouts on an established connection before giving up.
const MAX_TIMEOUTS: u32 = 7;
/// SYN retransmissions before a connect fails (sent at 0, 1 and 3 s, fails at 7 s).
const SYN_MAX_TIMEOUTS: u32 = 2;
/// Duplicate ACKs that trigger a fast retransmit.
const DUP_ACK_THRESHOLD: u32 = 3;
/// Packets acknowledged after a hole (by selective ACK) that mark the hole lost.
const SACK_LOSS_THRESHOLD: u32 = 3;
/// Send a keepalive when nothing was sent for this long.
const KEEPALIVE_US: u64 = 29_000_000;
/// Length of one base delay history bucket; two buckets make the window.
const DELAY_BUCKET_US: u64 = 60_000_000;
/// Recent delay samples kept; the smallest one filters jitter.
const RECENT_DELAYS: usize = 3;
/// Lowest congestion window after a loss.
const MIN_CWND: f64 = (2 * PAYLOAD_MAX) as f64;
/// Highest congestion window.
const MAX_CWND: f64 = (4 * 1024 * 1024) as f64;
/// Congestion window at the start.
const INITIAL_CWND: f64 = (4 * PAYLOAD_MAX) as f64;

/// The five packet types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PacketType {
    /// Data packet with payload.
    Data,
    /// Finalise: the last packet of the sender's stream.
    Fin,
    /// State: an ACK, carries no payload and does not use a sequence number.
    State,
    /// Reset: forcibly ends the connection.
    Reset,
    /// Connect: starts a connection.
    Syn,
}

impl PacketType {
    /// Wire code of this type.
    pub fn code(self) -> u8 {
        match self {
            Self::Data => 0,
            Self::Fin => 1,
            Self::State => 2,
            Self::Reset => 3,
            Self::Syn => 4,
        }
    }

    /// Type for a wire code.
    pub fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            0 => Self::Data,
            1 => Self::Fin,
            2 => Self::State,
            3 => Self::Reset,
            4 => Self::Syn,
            _ => return None,
        })
    }
}

/// The fixed packet header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Packet type.
    pub packet_type: PacketType,
    /// Connection id this packet belongs to.
    pub connection_id: u16,
    /// Sender's clock when sent, in microseconds (wrapping).
    pub timestamp_us: u32,
    /// Sender's last measured one way delay of our packets.
    pub timestamp_diff_us: u32,
    /// Bytes the sender can still receive.
    pub wnd_size: u32,
    /// Sequence number of this packet.
    pub seq_nr: u16,
    /// Last sequence number the sender received in order.
    pub ack_nr: u16,
}

/// A decoded packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// Fixed header.
    pub header: Header,
    /// Selective ACK bit mask, a non empty multiple of 4 bytes.
    pub sack: Option<Vec<u8>>,
    /// Payload after the extensions.
    pub payload: Vec<u8>,
}

/// uTP decoding and state errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UtpError {
    /// Fewer than 20 bytes.
    TooShort(usize),
    /// Larger than any datagram we accept.
    TooLarge(usize),
    /// Version other than 1.
    BadVersion(u8),
    /// Unknown packet type.
    BadType(u8),
    /// An extension runs past the end of the packet.
    TruncatedExtension,
    /// Selective ACK length not a non zero multiple of 4.
    BadSackLength(usize),
    /// More than one selective ACK extension.
    DuplicateSack,
    /// Extension chain longer than we accept.
    TooManyExtensions,
    /// `accept` was given a packet that is not a SYN.
    NotSyn,
}

impl fmt::Display for UtpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort(n) => write!(f, "utp packet too short: {n} bytes"),
            Self::TooLarge(n) => write!(f, "utp packet too large: {n} bytes"),
            Self::BadVersion(v) => write!(f, "unsupported utp version {v}"),
            Self::BadType(t) => write!(f, "unknown utp packet type {t}"),
            Self::TruncatedExtension => write!(f, "truncated utp extension"),
            Self::BadSackLength(n) => write!(f, "bad selective ack length {n}"),
            Self::DuplicateSack => write!(f, "duplicate selective ack extension"),
            Self::TooManyExtensions => write!(f, "too many utp extensions"),
            Self::NotSyn => write!(f, "not a utp syn packet"),
        }
    }
}

impl std::error::Error for UtpError {}

fn be16(buf: &[u8], at: usize) -> Result<u16, UtpError> {
    let b = buf.get(at..at + 2).ok_or(UtpError::TooShort(buf.len()))?;
    Ok(u16::from_be_bytes([
        b.first().copied().unwrap_or(0),
        b.get(1).copied().unwrap_or(0),
    ]))
}

fn be32(buf: &[u8], at: usize) -> Result<u32, UtpError> {
    let b = buf.get(at..at + 4).ok_or(UtpError::TooShort(buf.len()))?;
    let mut a = [0u8; 4];
    a.copy_from_slice(b);
    Ok(u32::from_be_bytes(a))
}

impl Packet {
    /// Decode one datagram. Unknown extensions are skipped.
    pub fn decode(buf: &[u8]) -> Result<Self, UtpError> {
        if buf.len() > DATAGRAM_MAX {
            return Err(UtpError::TooLarge(buf.len()));
        }
        if buf.len() < HEADER_LEN {
            return Err(UtpError::TooShort(buf.len()));
        }
        let first = buf.first().copied().unwrap_or(0);
        let version = first & 0x0f;
        if version != VERSION {
            return Err(UtpError::BadVersion(version));
        }
        let packet_type = PacketType::from_code(first >> 4).ok_or(UtpError::BadType(first >> 4))?;
        let header = Header {
            packet_type,
            connection_id: be16(buf, 2)?,
            timestamp_us: be32(buf, 4)?,
            timestamp_diff_us: be32(buf, 8)?,
            wnd_size: be32(buf, 12)?,
            seq_nr: be16(buf, 16)?,
            ack_nr: be16(buf, 18)?,
        };
        let mut ext = buf.get(1).copied().unwrap_or(0);
        let mut pos = HEADER_LEN;
        let mut sack = None;
        let mut count = 0;
        while ext != 0 {
            count += 1;
            if count > EXTENSIONS_MAX {
                return Err(UtpError::TooManyExtensions);
            }
            let next = *buf.get(pos).ok_or(UtpError::TruncatedExtension)?;
            let len = usize::from(*buf.get(pos + 1).ok_or(UtpError::TruncatedExtension)?);
            let start = pos + 2;
            let end = start + len;
            let data = buf.get(start..end).ok_or(UtpError::TruncatedExtension)?;
            if ext == 1 {
                if len == 0 || len % 4 != 0 {
                    return Err(UtpError::BadSackLength(len));
                }
                if sack.is_some() {
                    return Err(UtpError::DuplicateSack);
                }
                sack = Some(data.to_vec());
            }
            ext = next;
            pos = end;
        }
        let payload = buf.get(pos..).unwrap_or(&[]).to_vec();
        Ok(Self {
            header,
            sack,
            payload,
        })
    }

    /// Encode into a new buffer.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.payload.len() + 2 + SACK_BYTES_MAX);
        self.encode_into(&mut out);
        out
    }

    /// Append the encoded packet to `out`. A selective ACK mask is cut to a
    /// multiple of 4 bytes of at most 252 bytes; an empty one is left out.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        encode_parts(&self.header, self.sack.as_deref(), &self.payload, out);
    }
}

/// Moves up to `dst.len()` bytes from the front of `src` into `dst` with slice
/// copies; returns how many.
fn take_front(src: &mut VecDeque<u8>, dst: &mut [u8]) -> usize {
    let n = dst.len().min(src.len());
    let (a, b) = src.as_slices();
    let from_a = n.min(a.len());
    if let (Some(d), Some(s)) = (dst.get_mut(..from_a), a.get(..from_a)) {
        d.copy_from_slice(s);
    }
    let from_b = n - from_a;
    if let (Some(d), Some(s)) = (dst.get_mut(from_a..n), b.get(..from_b)) {
        d.copy_from_slice(s);
    }
    src.drain(..n);
    n
}

/// Encodes a packet from its parts, so a payload need not be copied into a
/// [`Packet`] first. See [`Packet::encode_into`].
fn encode_parts(h: &Header, sack: Option<&[u8]>, payload: &[u8], out: &mut Vec<u8>) {
    let sack = sack.map(|s| {
        let len = s.len().min(252) / 4 * 4;
        s.get(..len).unwrap_or(&[])
    });
    let sack = sack.filter(|s| !s.is_empty());
    out.push((h.packet_type.code() << 4) | VERSION);
    out.push(if sack.is_some() { 1 } else { 0 });
    out.extend_from_slice(&h.connection_id.to_be_bytes());
    out.extend_from_slice(&h.timestamp_us.to_be_bytes());
    out.extend_from_slice(&h.timestamp_diff_us.to_be_bytes());
    out.extend_from_slice(&h.wnd_size.to_be_bytes());
    out.extend_from_slice(&h.seq_nr.to_be_bytes());
    out.extend_from_slice(&h.ack_nr.to_be_bytes());
    if let Some(s) = sack {
        out.push(0);
        out.push(u8::try_from(s.len()).unwrap_or(252));
        out.extend_from_slice(s);
    }
    out.extend_from_slice(payload);
}

/// A RESET answering `packet`, for a packet that matches no connection.
pub fn reset_for(packet: &Packet, now_us: u64) -> Vec<u8> {
    Packet {
        header: Header {
            packet_type: PacketType::Reset,
            connection_id: packet.header.connection_id,
            timestamp_us: now_us as u32,
            timestamp_diff_us: 0,
            wnd_size: 0,
            seq_nr: 0,
            ack_nr: packet.header.seq_nr,
        },
        sack: None,
        payload: Vec::new(),
    }
    .encode()
}

/// `a` comes before `b` in wrapping 16 bit sequence space.
pub fn seq_lt(a: u16, b: u16) -> bool {
    (a.wrapping_sub(b) as i16) < 0
}

/// `a` comes after or equals `b` in wrapping 16 bit sequence space.
pub fn seq_ge(a: u16, b: u16) -> bool {
    !seq_lt(a, b)
}

/// `a` is before `b` on a wrapping 32 bit clock.
fn wrap32_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

/// LEDBAT base delay history: the minimum over a two minute window kept in
/// two one minute buckets, plus the last few samples.
#[derive(Debug, Clone)]
struct DelayHistory {
    current_bucket: Option<u32>,
    previous_bucket: Option<u32>,
    bucket_start_us: u64,
    recent: VecDeque<u32>,
}

impl DelayHistory {
    fn new(now_us: u64) -> Self {
        Self {
            current_bucket: None,
            previous_bucket: None,
            bucket_start_us: now_us,
            recent: VecDeque::with_capacity(RECENT_DELAYS),
        }
    }

    fn add(&mut self, sample: u32, now_us: u64) {
        if now_us.saturating_sub(self.bucket_start_us) >= DELAY_BUCKET_US {
            self.previous_bucket = self.current_bucket.take();
            self.bucket_start_us = now_us;
        }
        self.current_bucket = Some(match self.current_bucket {
            Some(m) if wrap32_lt(m, sample) => m,
            _ => sample,
        });
        if self.recent.len() == RECENT_DELAYS {
            self.recent.pop_front();
        }
        self.recent.push_back(sample);
    }

    fn base(&self) -> Option<u32> {
        match (self.current_bucket, self.previous_bucket) {
            (Some(a), Some(b)) => Some(if wrap32_lt(a, b) { a } else { b }),
            (a, b) => a.or(b),
        }
    }

    /// Queuing delay now: the smallest recent sample above the base.
    fn queuing_delay(&self) -> Option<u64> {
        let base = self.base()?;
        self.recent
            .iter()
            .map(|s| {
                let d = s.wrapping_sub(base) as i32;
                u64::try_from(d).unwrap_or(0)
            })
            .min()
    }
}

/// Connection states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// SYN sent, waiting for the answer.
    SynSent,
    /// Established; data flows.
    Connected,
    /// Both sides sent FIN and ours is acknowledged.
    Closed,
    /// The peer sent RESET.
    Reset,
    /// Too many retransmission timeouts.
    TimedOut,
}

#[derive(Debug, Clone)]
struct OutPacket {
    seq: u16,
    packet_type: PacketType,
    payload: Vec<u8>,
    transmissions: u32,
    sent_us: u64,
    need_send: bool,
    in_flight: bool,
    acked: bool,
}

/// One uTP stream: sequence numbers, buffers, timers and LEDBAT.
#[derive(Debug, Clone)]
pub struct Connection {
    state: State,
    conn_id_recv: u16,
    conn_id_send: u16,
    seq_nr: u16,
    ack_nr: u16,
    // sending
    send_buf: VecDeque<u8>,
    outstanding: VecDeque<OutPacket>,
    outstanding_bytes: usize,
    cur_window: usize,
    cwnd: f64,
    slow_start: bool,
    peer_wnd: usize,
    last_ack_recv: u16,
    dup_acks: u32,
    fast_resend_seq: u16,
    recovery_seq: Option<u16>,
    /// Some outstanding packet may need a resend: only then is the
    /// outstanding queue scanned in `poll_transmit`.
    resend_hint: bool,
    // timing
    rtt_us: u64,
    rtt_var_us: u64,
    have_rtt: bool,
    rto_us: u64,
    rto_deadline: Option<u64>,
    timeouts: u32,
    reply_micro: u32,
    delay: DelayHistory,
    last_send_us: u64,
    // receiving
    recv_buf: VecDeque<u8>,
    reorder: HashMap<u16, (bool, Vec<u8>)>,
    reorder_bytes: usize,
    eof: bool,
    ack_due: bool,
    // closing
    close_requested: bool,
    fin_seq: Option<u16>,
    fin_acked: bool,
}

impl Connection {
    fn blank(conn_id_recv: u16, conn_id_send: u16, seq_nr: u16, now_us: u64) -> Self {
        Self {
            state: State::SynSent,
            conn_id_recv,
            conn_id_send,
            seq_nr,
            ack_nr: 0,
            send_buf: VecDeque::new(),
            outstanding: VecDeque::new(),
            outstanding_bytes: 0,
            cur_window: 0,
            cwnd: INITIAL_CWND,
            slow_start: true,
            peer_wnd: RECV_WINDOW,
            last_ack_recv: seq_nr.wrapping_sub(1),
            dup_acks: 0,
            fast_resend_seq: seq_nr,
            recovery_seq: None,
            resend_hint: false,
            rtt_us: 0,
            rtt_var_us: 0,
            have_rtt: false,
            rto_us: RTO_INITIAL_US,
            rto_deadline: None,
            timeouts: 0,
            reply_micro: 0,
            delay: DelayHistory::new(now_us),
            last_send_us: now_us,
            recv_buf: VecDeque::new(),
            reorder: HashMap::new(),
            reorder_bytes: 0,
            eof: false,
            ack_due: false,
            close_requested: false,
            fin_seq: None,
            fin_acked: false,
        }
    }

    /// Start an outbound connection that receives on `conn_id_recv`.
    /// `random` picks the first sequence number. Returns the SYN to send.
    pub fn connect(conn_id_recv: u16, now_us: u64, random: u64) -> (Self, Vec<u8>) {
        let seq = (random as u16).max(1);
        let mut c = Self::blank(conn_id_recv, conn_id_recv.wrapping_add(1), seq, now_us);
        c.push_outstanding(PacketType::Syn, Vec::new());
        let bytes = c.send_outstanding(0, now_us).unwrap_or_default();
        (c, bytes)
    }

    /// Answer a SYN. The STATE reply comes from `poll_transmit`.
    pub fn accept(syn: &Packet, now_us: u64, random: u64) -> Result<Self, UtpError> {
        if syn.header.packet_type != PacketType::Syn {
            return Err(UtpError::NotSyn);
        }
        let id = syn.header.connection_id;
        let mut c = Self::blank(id.wrapping_add(1), id, (random as u16).max(1), now_us);
        c.state = State::Connected;
        c.ack_nr = syn.header.seq_nr;
        c.peer_wnd = syn.header.wnd_size as usize;
        c.reply_micro = (now_us as u32).wrapping_sub(syn.header.timestamp_us);
        c.ack_due = true;
        Ok(c)
    }

    /// Id that incoming packets of this connection carry.
    pub fn conn_id_recv(&self) -> u16 {
        self.conn_id_recv
    }

    /// Id that outgoing packets (other than the SYN) carry.
    pub fn conn_id_send(&self) -> u16 {
        self.conn_id_send
    }

    /// Current state.
    pub fn state(&self) -> State {
        self.state
    }

    /// Handshake done and not ended.
    pub fn is_connected(&self) -> bool {
        self.state == State::Connected
    }

    /// Ended cleanly: both FINs exchanged.
    pub fn is_closed(&self) -> bool {
        self.state == State::Closed
    }

    /// Ended by a RESET from the peer.
    pub fn is_reset(&self) -> bool {
        self.state == State::Reset
    }

    /// Ended because the peer stopped answering.
    pub fn is_timed_out(&self) -> bool {
        self.state == State::TimedOut
    }

    /// Nothing more to do for us once the application lets go: ended, or our FIN is acknowledged.
    pub fn is_done(&self) -> bool {
        matches!(self.state, State::Closed | State::Reset | State::TimedOut) || self.fin_acked
    }

    /// The peer's FIN arrived and every byte before it was read.
    pub fn is_eof(&self) -> bool {
        self.eof && self.recv_buf.is_empty()
    }

    /// Bytes waiting in the receive buffer.
    pub fn readable(&self) -> usize {
        self.recv_buf.len()
    }

    /// Bytes `write` would take now.
    pub fn send_capacity(&self) -> usize {
        if self.close_requested || !matches!(self.state, State::SynSent | State::Connected) {
            return 0;
        }
        SEND_BUFFER.saturating_sub(self.send_buf.len() + self.outstanding_bytes)
    }

    /// Unsent and unacknowledged bytes.
    pub fn send_pending(&self) -> usize {
        self.send_buf.len() + self.outstanding_bytes
    }

    /// Congestion window in bytes.
    pub fn cwnd(&self) -> usize {
        self.cwnd as usize
    }

    /// Current retransmission timeout.
    pub fn rto_us(&self) -> u64 {
        self.rto_us
    }

    /// An ACK is waiting to be sent.
    pub fn ack_pending(&self) -> bool {
        self.ack_due
    }

    /// Queue bytes for sending; returns how many were taken.
    pub fn write(&mut self, data: &[u8]) -> usize {
        let n = self.send_capacity().min(data.len());
        self.send_buf.extend(data.get(..n).unwrap_or_default());
        n
    }

    /// Read received bytes in order; returns how many were copied.
    pub fn read(&mut self, buf: &mut [u8]) -> usize {
        let before = self.advertised_window();
        let n = take_front(&mut self.recv_buf, buf);
        let after = self.advertised_window();
        if before < RECV_WINDOW / 2 && after >= RECV_WINDOW / 2 && self.state == State::Connected {
            // Window update so a stalled sender resumes.
            self.ack_due = true;
        }
        n
    }

    /// `close` was called: no more writes.
    pub fn is_write_closed(&self) -> bool {
        self.close_requested
    }

    /// Ask for a FIN once everything queued is sent.
    pub fn close(&mut self) {
        self.close_requested = true;
    }

    fn advertised_window(&self) -> usize {
        RECV_WINDOW.saturating_sub(self.recv_buf.len() + self.reorder_bytes)
    }

    /// Feed a packet addressed to this connection.
    pub fn on_packet(&mut self, p: &Packet, now_us: u64) {
        let h = &p.header;
        if matches!(self.state, State::Reset | State::TimedOut) {
            return;
        }
        match h.packet_type {
            PacketType::Reset => {
                if self.state != State::Closed {
                    self.state = State::Reset;
                }
                return;
            }
            PacketType::Syn => {
                // A repeated SYN: our STATE reply was lost.
                if h.seq_nr == self.ack_nr {
                    self.ack_due = true;
                }
                return;
            }
            _ => {}
        }
        if self.state == State::SynSent {
            let syn_seq = self.seq_nr.wrapping_sub(1);
            if h.ack_nr != syn_seq {
                return;
            }
            self.state = State::Connected;
            // The acceptor's first data packet carries the seq_nr of its STATE.
            self.ack_nr = h.seq_nr.wrapping_sub(1);
        }
        self.reply_micro = (now_us as u32).wrapping_sub(h.timestamp_us);
        self.peer_wnd = h.wnd_size as usize;
        if h.timestamp_diff_us != 0 {
            self.delay.add(h.timestamp_diff_us, now_us);
        }
        let pure_ack = h.packet_type == PacketType::State && p.payload.is_empty();
        self.process_ack(h.ack_nr, p.sack.as_deref(), pure_ack, now_us);
        match h.packet_type {
            PacketType::Data => self.process_data(h.seq_nr, false, &p.payload),
            PacketType::Fin => self.process_data(h.seq_nr, true, &[]),
            _ => {}
        }
        if self.eof && self.fin_acked && self.state == State::Connected {
            self.state = State::Closed;
        }
    }

    fn process_data(&mut self, seq: u16, fin: bool, payload: &[u8]) {
        if self.state == State::Closed {
            self.ack_due = true;
            return;
        }
        let d = seq.wrapping_sub(self.ack_nr.wrapping_add(1));
        if d >= 0x8000 {
            // Already have it: our ACK was lost, send it again.
            self.ack_due = true;
            return;
        }
        if self.eof {
            return;
        }
        if d == 0 {
            if !self.deliver(seq, fin, payload) {
                return;
            }
            loop {
                let next = self.ack_nr.wrapping_add(1);
                let Some((f, data)) = self.reorder.remove(&next) else {
                    break;
                };
                self.reorder_bytes -= data.len();
                if !self.deliver(next, f, &data) {
                    self.reorder_bytes += data.len();
                    self.reorder.insert(next, (f, data));
                    break;
                }
                if self.eof {
                    break;
                }
            }
            if self.eof {
                self.reorder.clear();
                self.reorder_bytes = 0;
            }
            self.ack_due = true;
        } else if d < REORDER_MAX {
            if !self.reorder.contains_key(&seq)
                && self.recv_buf.len() + self.reorder_bytes + payload.len() <= RECV_WINDOW
            {
                self.reorder_bytes += payload.len();
                self.reorder.insert(seq, (fin, payload.to_vec()));
            }
            self.ack_due = true;
        }
    }

    /// Move an in order packet into the receive buffer. False when it does not fit.
    fn deliver(&mut self, seq: u16, fin: bool, payload: &[u8]) -> bool {
        if self.recv_buf.len() + payload.len() > RECV_WINDOW + PAYLOAD_MAX {
            return false;
        }
        self.ack_nr = seq;
        if fin {
            self.eof = true;
        } else {
            self.recv_buf.extend(payload.iter());
        }
        true
    }

    fn rtt_sample(&mut self, sample_us: u64) {
        if self.have_rtt {
            let delta = self.rtt_us.abs_diff(sample_us);
            let var = self.rtt_var_us as i64 + (delta as i64 - self.rtt_var_us as i64) / 4;
            let rtt = self.rtt_us as i64 + (sample_us as i64 - self.rtt_us as i64) / 8;
            self.rtt_var_us = u64::try_from(var).unwrap_or(0);
            self.rtt_us = u64::try_from(rtt).unwrap_or(0);
        } else {
            self.rtt_us = sample_us;
            self.rtt_var_us = sample_us / 2;
            self.have_rtt = true;
        }
        self.rto_us = (self.rtt_us + 4 * self.rtt_var_us).clamp(RTO_MIN_US, RTO_MAX_US);
    }

    /// Account one packet as acknowledged; returns its payload size.
    fn ack_one(&mut self, idx: usize, now_us: u64) -> usize {
        let Some(op) = self.outstanding.get_mut(idx) else {
            return 0;
        };
        if op.acked {
            return 0;
        }
        op.acked = true;
        let len = op.payload.len();
        let in_flight = op.in_flight;
        op.in_flight = false;
        let sample = (op.transmissions == 1).then(|| now_us.saturating_sub(op.sent_us));
        if in_flight {
            self.cur_window -= len;
        }
        if let Some(s) = sample {
            self.rtt_sample(s);
        }
        len
    }

    fn mark_lost(&mut self, idx: usize) {
        let Some(op) = self.outstanding.get_mut(idx) else {
            return;
        };
        if op.acked || op.need_send {
            return;
        }
        op.need_send = true;
        self.resend_hint = true;
        let seq = op.seq;
        if op.in_flight {
            op.in_flight = false;
            self.cur_window -= op.payload.len();
        }
        self.fast_resend_seq = seq.wrapping_add(1);
        let cut = match self.recovery_seq {
            None => true,
            Some(r) => seq_ge(seq, r),
        };
        if cut {
            self.cwnd = (self.cwnd / 2.0).max(MIN_CWND);
            self.slow_start = false;
            self.recovery_seq = Some(self.seq_nr);
        }
    }

    fn process_ack(&mut self, ack_nr: u16, sack: Option<&[u8]>, pure_ack: bool, now_us: u64) {
        let Some(front) = self.outstanding.front().map(|o| o.seq) else {
            self.last_ack_recv = ack_nr;
            return;
        };
        let mut n = usize::from(ack_nr.wrapping_sub(front).wrapping_add(1));
        if n > self.outstanding.len() {
            n = 0;
        }
        let mut bytes_acked = 0;
        for i in 0..n {
            bytes_acked += self.ack_one(i, now_us);
        }
        for _ in 0..n {
            if let Some(op) = self.outstanding.pop_front() {
                self.outstanding_bytes -= op.payload.len();
                // Only a cumulative ACK counts for our FIN: a selective ACK
                // means the peer still waits for earlier data.
                if self.fin_seq == Some(op.seq) {
                    self.fin_acked = true;
                }
            }
        }
        if n > 0 {
            self.timeouts = 0;
            self.dup_acks = 0;
        } else if pure_ack && ack_nr == self.last_ack_recv && !self.outstanding.is_empty() {
            self.dup_acks += 1;
            if self.dup_acks == DUP_ACK_THRESHOLD
                && self
                    .outstanding
                    .front()
                    .is_some_and(|o| seq_ge(o.seq, self.fast_resend_seq))
            {
                self.mark_lost(0);
            }
        }
        self.last_ack_recv = ack_nr;

        if let (Some(mask), Some(front)) = (sack, self.outstanding.front().map(|o| o.seq)) {
            let base = ack_nr.wrapping_add(2);
            let offset = usize::from(base.wrapping_sub(front));
            if offset < self.outstanding.len() {
                for (byte_i, byte) in mask.iter().enumerate() {
                    for bit in 0..8 {
                        if byte & (1 << bit) != 0 {
                            let idx = offset + byte_i * 8 + bit;
                            if idx < self.outstanding.len() {
                                bytes_acked += self.ack_one(idx, now_us);
                            }
                        }
                    }
                }
                // A hole with enough packets acknowledged after it is lost.
                let mut after = 0u32;
                for idx in (0..self.outstanding.len()).rev() {
                    let Some(op) = self.outstanding.get(idx) else {
                        continue;
                    };
                    if op.acked {
                        after += 1;
                    } else if after >= SACK_LOSS_THRESHOLD
                        && op.transmissions > 0
                        && seq_ge(op.seq, self.fast_resend_seq)
                    {
                        self.mark_lost(idx);
                    }
                }
            }
        }

        if self.outstanding.is_empty() {
            self.rto_deadline = None;
        } else if n > 0 {
            self.rto_deadline = Some(now_us + self.rto_us);
        }
        if bytes_acked > 0 {
            self.ledbat(bytes_acked);
        }
    }

    fn ledbat(&mut self, bytes_acked: usize) {
        let delay = self.delay.queuing_delay().unwrap_or(0) as f64;
        let target = TARGET_DELAY_US as f64;
        let acked = bytes_acked as f64;
        if self.slow_start && delay < target / 2.0 {
            self.cwnd += acked;
        } else {
            self.slow_start = false;
            let delay_factor = ((target - delay) / target).clamp(-1.0, 1.0);
            let window_factor = acked.min(self.cwnd) / self.cwnd;
            self.cwnd += MAX_CWND_INCREASE_PER_RTT * delay_factor * window_factor;
        }
        self.cwnd = self.cwnd.clamp(MIN_CWND, MAX_CWND);
    }

    fn push_outstanding(&mut self, packet_type: PacketType, payload: Vec<u8>) {
        self.outstanding_bytes += payload.len();
        self.outstanding.push_back(OutPacket {
            seq: self.seq_nr,
            packet_type,
            payload,
            transmissions: 0,
            sent_us: 0,
            need_send: true,
            in_flight: false,
            acked: false,
        });
        self.seq_nr = self.seq_nr.wrapping_add(1);
    }

    fn header(&self, packet_type: PacketType, seq_nr: u16, now_us: u64) -> Header {
        Header {
            packet_type,
            connection_id: if packet_type == PacketType::Syn {
                self.conn_id_recv
            } else {
                self.conn_id_send
            },
            timestamp_us: now_us as u32,
            timestamp_diff_us: self.reply_micro,
            wnd_size: u32::try_from(self.advertised_window()).unwrap_or(u32::MAX),
            seq_nr,
            ack_nr: if packet_type == PacketType::Syn {
                0
            } else {
                self.ack_nr
            },
        }
    }

    fn send_outstanding(&mut self, idx: usize, now_us: u64) -> Option<Vec<u8>> {
        let (seq, packet_type) = {
            let op = self.outstanding.get(idx)?;
            (op.seq, op.packet_type)
        };
        let header = self.header(packet_type, seq, now_us);
        let op = self.outstanding.get(idx)?;
        let mut bytes = Vec::with_capacity(HEADER_LEN + op.payload.len());
        encode_parts(&header, None, &op.payload, &mut bytes);
        let op = self.outstanding.get_mut(idx)?;
        op.transmissions += 1;
        op.sent_us = now_us;
        op.need_send = false;
        if !op.in_flight {
            op.in_flight = true;
            self.cur_window += op.payload.len();
        }
        if packet_type != PacketType::Syn {
            self.ack_due = false;
        }
        self.last_send_us = now_us;
        if self.rto_deadline.is_none() {
            self.rto_deadline = Some(now_us + self.rto_us);
        }
        Some(bytes)
    }

    fn window(&self) -> usize {
        (self.cwnd as usize).min(self.peer_wnd)
    }

    fn fits(&self, len: usize) -> bool {
        self.cur_window == 0 || self.cur_window + len <= self.window()
    }

    fn sack_mask(&self) -> Option<Vec<u8>> {
        if self.reorder.is_empty() {
            return None;
        }
        let base = self.ack_nr.wrapping_add(2);
        let mut mask = [0u8; SACK_BYTES_MAX];
        let mut highest = 0usize;
        for seq in self.reorder.keys() {
            let off = usize::from(seq.wrapping_sub(base));
            if off < SACK_BYTES_MAX * 8 {
                if let Some(b) = mask.get_mut(off / 8) {
                    *b |= 1 << (off % 8);
                }
                highest = highest.max(off);
            }
        }
        let len = (highest / 32 + 1) * 4;
        Some(mask.get(..len).unwrap_or(&mask).to_vec())
    }

    /// Next packet to put on the wire, if any. Call until it returns `None`.
    pub fn poll_transmit(&mut self, now_us: u64) -> Option<Vec<u8>> {
        match self.state {
            State::Reset | State::TimedOut => return None,
            State::SynSent => {
                let idx = self.outstanding.iter().position(|o| o.need_send)?;
                return self.send_outstanding(idx, now_us);
            }
            State::Connected | State::Closed => {}
        }
        // Retransmissions first.
        if self.resend_hint {
            match self
                .outstanding
                .iter()
                .position(|o| o.need_send && !o.acked)
            {
                Some(idx) => {
                    let len = self.outstanding.get(idx).map_or(0, |o| o.payload.len());
                    if self.fits(len) {
                        return self.send_outstanding(idx, now_us);
                    }
                }
                None => self.resend_hint = false,
            }
        }
        if self.state == State::Connected {
            // New data.
            if !self.send_buf.is_empty() && self.outstanding.len() < OUTSTANDING_MAX {
                let len = self.send_buf.len().min(PAYLOAD_MAX);
                if self.fits(len) {
                    let mut payload = vec![0u8; len];
                    take_front(&mut self.send_buf, &mut payload);
                    self.push_outstanding(PacketType::Data, payload);
                    let idx = self.outstanding.len() - 1;
                    return self.send_outstanding(idx, now_us);
                }
            }
            // FIN once everything queued went out.
            if self.close_requested
                && self.fin_seq.is_none()
                && self.send_buf.is_empty()
                && self.outstanding.len() < OUTSTANDING_MAX
            {
                self.fin_seq = Some(self.seq_nr);
                self.push_outstanding(PacketType::Fin, Vec::new());
                let idx = self.outstanding.len() - 1;
                return self.send_outstanding(idx, now_us);
            }
        }
        if self.ack_due {
            self.ack_due = false;
            self.last_send_us = now_us;
            return Some(
                Packet {
                    header: self.header(PacketType::State, self.seq_nr, now_us),
                    sack: self.sack_mask(),
                    payload: Vec::new(),
                }
                .encode(),
            );
        }
        None
    }

    /// When `on_timeout` should next be called, as an absolute time.
    pub fn next_timeout(&self, _now_us: u64) -> Option<u64> {
        let rto = if self.outstanding.is_empty() {
            None
        } else {
            self.rto_deadline
        };
        let keepalive =
            (self.state == State::Connected).then_some(self.last_send_us + KEEPALIVE_US);
        match (rto, keepalive) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Handle expired timers: retransmission timeout and keepalive.
    pub fn on_timeout(&mut self, now_us: u64) {
        if matches!(self.state, State::Reset | State::TimedOut) {
            return;
        }
        if !self.outstanding.is_empty() && self.rto_deadline.is_some_and(|d| now_us >= d) {
            self.timeouts += 1;
            let limit = if self.state == State::SynSent {
                SYN_MAX_TIMEOUTS
            } else {
                MAX_TIMEOUTS
            };
            if self.timeouts > limit {
                self.state = State::TimedOut;
                return;
            }
            self.rto_us = (self.rto_us * 2).min(RTO_MAX_US);
            self.cwnd = PAYLOAD_MAX as f64;
            self.slow_start = false;
            self.cur_window = 0;
            for op in self.outstanding.iter_mut() {
                op.in_flight = false;
                if !op.acked {
                    op.need_send = true;
                }
            }
            self.resend_hint = true;
            self.fast_resend_seq = self.seq_nr;
            self.recovery_seq = Some(self.seq_nr);
            self.dup_acks = 0;
            self.rto_deadline = Some(now_us + self.rto_us);
        }
        if self.state == State::Connected && now_us >= self.last_send_us + KEEPALIVE_US {
            self.ack_due = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::Rng;

    fn header(t: PacketType) -> Header {
        Header {
            packet_type: t,
            connection_id: 0xbeef,
            timestamp_us: 0x0102_0304,
            timestamp_diff_us: 0x0506_0708,
            wnd_size: 0x0010_0000,
            seq_nr: 0xfffe,
            ack_nr: 7,
        }
    }

    #[test]
    fn header_round_trip_all_types() {
        for t in [
            PacketType::Data,
            PacketType::Fin,
            PacketType::State,
            PacketType::Reset,
            PacketType::Syn,
        ] {
            let p = Packet {
                header: header(t),
                sack: None,
                payload: b"hello".to_vec(),
            };
            let bytes = p.encode();
            assert_eq!(bytes.len(), HEADER_LEN + 5);
            assert_eq!(bytes[0], (t.code() << 4) | 1);
            assert_eq!(Packet::decode(&bytes).unwrap(), p);
        }
    }

    #[test]
    fn header_wire_layout() {
        let p = Packet {
            header: header(PacketType::State),
            sack: None,
            payload: Vec::new(),
        };
        let b = p.encode();
        assert_eq!(
            b,
            [
                0x21, 0, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0x10, 0, 0, 0xff, 0xfe, 0, 7
            ]
        );
    }

    #[test]
    fn sack_round_trip_and_layout() {
        let p = Packet {
            header: header(PacketType::State),
            sack: Some(vec![0b0000_0101, 0, 0, 0x80]),
            payload: Vec::new(),
        };
        let b = p.encode();
        assert_eq!(b[1], 1);
        assert_eq!(&b[20..], &[0, 4, 0b0000_0101, 0, 0, 0x80]);
        assert_eq!(Packet::decode(&b).unwrap(), p);
    }

    #[test]
    fn unknown_extension_skipped_and_bad_sack_rejected() {
        let mut b = Packet {
            header: header(PacketType::Data),
            sack: None,
            payload: Vec::new(),
        }
        .encode();
        b[1] = 9;
        b.extend_from_slice(&[1, 2, 0xaa, 0xbb, 0, 4, 1, 0, 0, 0]);
        b.extend_from_slice(b"xy");
        let p = Packet::decode(&b).unwrap();
        assert_eq!(p.sack, Some(vec![1, 0, 0, 0]));
        assert_eq!(p.payload, b"xy");

        let mut bad = b.clone();
        bad[20] = 1;
        bad[1] = 1;
        bad[21] = 3;
        assert_eq!(Packet::decode(&bad), Err(UtpError::BadSackLength(3)));
        let mut trunc = b[..23].to_vec();
        trunc[1] = 9;
        assert_eq!(Packet::decode(&trunc), Err(UtpError::TruncatedExtension));
        let mut v2 = b.clone();
        v2[0] = 0x02;
        assert_eq!(Packet::decode(&v2), Err(UtpError::BadVersion(2)));
        let mut t = b.clone();
        t[0] = 0x51;
        assert_eq!(Packet::decode(&t), Err(UtpError::BadType(5)));
        assert_eq!(Packet::decode(&b[..19]), Err(UtpError::TooShort(19)));
    }

    #[test]
    fn random_bytes_never_panic() {
        let mut rng = Rng::new(0x5eed_0075);
        for i in 0..20_000 {
            let len = rng.below(80) as usize;
            let mut b = rng.bytes(len);
            if i % 2 == 0 && b.len() > 1 {
                b[0] = (b[0] & 0xf0) | 1;
            }
            let _ = Packet::decode(&b);
        }
        // Random valid packets also feed a connection without panics.
        let (mut c, _) = Connection::connect(10, 0, 3);
        for t in 0..5_000u64 {
            let len = 20 + rng.below(60) as usize;
            let mut b = rng.bytes(len);
            b[0] = ((rng.below(5) as u8) << 4) | 1;
            b[1] = 0;
            if let Ok(p) = Packet::decode(&b) {
                c.on_packet(&p, t * 1000);
                while c.poll_transmit(t * 1000).is_some() {}
                c.on_timeout(t * 1000);
            }
        }
    }

    #[test]
    fn wrapping_sequence_arithmetic() {
        assert!(seq_lt(65535, 0));
        assert!(seq_lt(65000, 100));
        assert!(!seq_lt(100, 65000));
        assert!(seq_ge(0, 65535));
        assert!(seq_ge(5, 5));
        assert!(wrap32_lt(u32::MAX, 3));
    }

    /// Deliver packets both ways until quiet. `drop` decides per packet.
    fn pump(
        a: &mut Connection,
        b: &mut Connection,
        now: u64,
        mut drop: impl FnMut(bool, &Packet) -> bool,
    ) {
        for _ in 0..10_000 {
            let mut moved = false;
            while let Some(bytes) = a.poll_transmit(now) {
                moved = true;
                let p = Packet::decode(&bytes).unwrap();
                if !drop(true, &p) {
                    b.on_packet(&p, now);
                }
            }
            while let Some(bytes) = b.poll_transmit(now) {
                moved = true;
                let p = Packet::decode(&bytes).unwrap();
                if !drop(false, &p) {
                    a.on_packet(&p, now);
                }
            }
            if !moved {
                return;
            }
        }
    }

    fn pair(now: u64) -> (Connection, Connection) {
        let (mut a, syn) = Connection::connect(1000, now, 0x1234);
        let syn = Packet::decode(&syn).unwrap();
        assert_eq!(syn.header.packet_type, PacketType::Syn);
        assert_eq!(syn.header.connection_id, 1000);
        let mut b = Connection::accept(&syn, now, 0xfff0).unwrap();
        assert_eq!(b.conn_id_recv(), 1001);
        assert_eq!(b.conn_id_send(), 1000);
        assert_eq!(a.state(), State::SynSent);
        pump(&mut a, &mut b, now, |_, _| false);
        assert!(a.is_connected() && b.is_connected());
        (a, b)
    }

    fn read_all(c: &mut Connection) -> Vec<u8> {
        let mut out = vec![0; c.readable()];
        let n = c.read(&mut out);
        out.truncate(n);
        out
    }

    #[test]
    fn handshake_data_and_fin() {
        let (mut a, mut b) = pair(1_000);
        assert_eq!(a.write(b"ping"), 4);
        assert_eq!(b.write(b"pong!"), 5);
        pump(&mut a, &mut b, 2_000, |_, _| false);
        assert_eq!(read_all(&mut b), b"ping");
        assert_eq!(read_all(&mut a), b"pong!");

        // Data across the 16 bit sequence wrap (b started near 0xfff0).
        let data: Vec<u8> = (0..60_000u32).map(|i| (i * 7) as u8).collect();
        let mut got = Vec::new();
        let mut off = 0;
        let mut t = 3_000;
        while got.len() < data.len() {
            off += b.write(&data[off..]);
            pump(&mut a, &mut b, t, |_, _| false);
            got.extend(read_all(&mut a));
            t += 1_000;
        }
        assert_eq!(got, data);

        a.close();
        pump(&mut a, &mut b, t, |_, _| false);
        assert!(b.is_eof());
        assert!(!b.is_closed());
        assert_eq!(b.write(b"late"), 4);
        pump(&mut a, &mut b, t, |_, _| false);
        assert_eq!(read_all(&mut a), b"late");
        b.close();
        pump(&mut a, &mut b, t, |_, _| false);
        assert!(a.is_closed() && b.is_closed());
        assert!(a.is_eof());
    }

    #[test]
    fn reset_ends_connection() {
        let (mut a, _b) = pair(0);
        let p = Packet {
            header: Header {
                packet_type: PacketType::Reset,
                connection_id: a.conn_id_recv(),
                timestamp_us: 0,
                timestamp_diff_us: 0,
                wnd_size: 0,
                seq_nr: 0,
                ack_nr: 0,
            },
            sack: None,
            payload: Vec::new(),
        };
        a.on_packet(&p, 10);
        assert!(a.is_reset());
        assert_eq!(a.write(b"x"), 0);
        assert!(a.poll_transmit(20).is_none());
        let r = Packet::decode(&reset_for(&p, 5)).unwrap();
        assert_eq!(r.header.packet_type, PacketType::Reset);
    }

    #[test]
    fn syn_lost_then_retransmitted_then_gives_up() {
        let (mut a, _syn) = Connection::connect(5, 0, 9);
        assert_eq!(a.next_timeout(0), Some(RTO_INITIAL_US));
        a.on_timeout(RTO_INITIAL_US);
        let again = Packet::decode(&a.poll_transmit(RTO_INITIAL_US).unwrap()).unwrap();
        assert_eq!(again.header.packet_type, PacketType::Syn);
        let mut t = RTO_INITIAL_US;
        for _ in 0..10 {
            if a.is_timed_out() {
                break;
            }
            t = a.next_timeout(t).unwrap();
            a.on_timeout(t);
            while a.poll_transmit(t).is_some() {}
        }
        assert!(a.is_timed_out());
        assert!(t <= 7_000_000, "gave up at {t}");
    }

    #[test]
    fn duplicate_syn_is_answered_again() {
        let (_a, syn) = Connection::connect(77, 0, 1);
        let syn = Packet::decode(&syn).unwrap();
        let mut b = Connection::accept(&syn, 0, 2).unwrap();
        assert!(b.poll_transmit(0).is_some());
        assert!(b.poll_transmit(0).is_none());
        b.on_packet(&syn, 10);
        let st = Packet::decode(&b.poll_transmit(10).unwrap()).unwrap();
        assert_eq!(st.header.packet_type, PacketType::State);
        assert_eq!(st.header.ack_nr, syn.header.seq_nr);
    }

    #[test]
    fn retransmit_after_timeout_and_fast_retransmit() {
        let (mut a, mut b) = pair(0);
        // Timeout path: drop everything once.
        a.write(&[1u8; 3000]);
        pump(&mut a, &mut b, 100, |from_a, _| from_a);
        assert_eq!(b.readable(), 0);
        let deadline = a.next_timeout(100).unwrap();
        a.on_timeout(deadline);
        assert_eq!(a.cwnd(), PAYLOAD_MAX);
        assert!(a.rto_us() >= 2 * RTO_MIN_US);
        let mut t = deadline;
        while b.readable() < 3000 {
            pump(&mut a, &mut b, t, |_, _| false);
            t += 1000;
            a.on_timeout(t);
        }
        assert_eq!(read_all(&mut b), vec![1u8; 3000]);

        // Fast retransmit: drop the first data packet of a burst, no timer.
        let mut a2 = a.clone();
        let mut b2 = b.clone();
        a2.cwnd = 50_000.0;
        a2.write(&[2u8; 20 * PAYLOAD_MAX]);
        let mut dropped = false;
        pump(&mut a2, &mut b2, t + 10, |from_a, p| {
            if from_a && p.header.packet_type == PacketType::Data && !dropped {
                dropped = true;
                return true;
            }
            false
        });
        assert!(dropped);
        assert_eq!(read_all(&mut b2), vec![2u8; 20 * PAYLOAD_MAX]);
    }

    #[test]
    fn reorder_buffer_and_sack() {
        let (mut a, mut b) = pair(0);
        a.cwnd = 100_000.0;
        let data: Vec<u8> = (0..10 * PAYLOAD_MAX).map(|i| i as u8).collect();
        a.write(&data);
        let mut pkts = Vec::new();
        while let Some(p) = a.poll_transmit(10) {
            pkts.push(p);
        }
        assert_eq!(pkts.len(), 10);
        // Deliver in reverse order except the first, which comes last.
        for p in pkts.iter().skip(1).rev() {
            b.on_packet(&Packet::decode(p).unwrap(), 20);
        }
        assert_eq!(b.readable(), 0);
        let ack = Packet::decode(&b.poll_transmit(20).unwrap()).unwrap();
        let mask = ack.sack.clone().unwrap();
        // Packets 2..=10 of the burst: bits 0..=8 set relative to ack_nr + 2.
        assert_eq!(mask, vec![0xff, 0x01, 0, 0]);
        a.on_packet(&ack, 30);
        // The first packet has 9 acknowledged after it: marked lost and resent.
        let resent = Packet::decode(&a.poll_transmit(30).unwrap()).unwrap();
        assert_eq!(
            resent.header.seq_nr,
            Packet::decode(&pkts[0]).unwrap().header.seq_nr
        );
        b.on_packet(&resent, 40);
        assert_eq!(read_all(&mut b), data);
    }

    #[test]
    fn reorder_buffer_is_capped() {
        let (mut a, mut b) = pair(0);
        let mut p = Packet::decode(&{
            a.write(b"x");
            a.poll_transmit(1).unwrap()
        })
        .unwrap();
        p.header.seq_nr = p.header.seq_nr.wrapping_add(REORDER_MAX + 5);
        b.on_packet(&p, 2);
        assert!(b.reorder.is_empty());
        p.header.seq_nr = p.header.seq_nr.wrapping_sub(10);
        p.payload = vec![0; RECV_WINDOW + 1];
        b.on_packet(&p, 3);
        assert!(b.reorder.is_empty());
    }

    /// Run a bulk transfer with every ACK carrying `extra_delay` above the base.
    fn cwnd_under_delay(extra_delay: u32) -> (usize, usize) {
        let (mut a2, mut b2) = pair(0);
        a2.slow_start = false;
        a2.cwnd = 100_000.0;
        // The base delay is 1000 us; every ACK reports base plus `extra_delay`.
        a2.delay.add(1000, 0);
        let mut t = 10;
        let before = a2.cwnd();
        for _ in 0..50 {
            a2.write(&[0u8; 50_000]);
            for _ in 0..1000 {
                let mut moved = false;
                while let Some(bytes) = a2.poll_transmit(t) {
                    moved = true;
                    b2.on_packet(&Packet::decode(&bytes).unwrap(), t);
                }
                while let Some(bytes) = b2.poll_transmit(t) {
                    moved = true;
                    let mut p = Packet::decode(&bytes).unwrap();
                    p.header.timestamp_diff_us = 1000 + extra_delay;
                    a2.on_packet(&p, t);
                }
                if !moved {
                    break;
                }
            }
            read_all(&mut b2);
            t += 1000;
        }
        (before, a2.cwnd())
    }

    #[test]
    fn ledbat_shrinks_above_target_and_grows_below() {
        let (before, after) = cwnd_under_delay(250_000);
        assert!(after < before, "above target: {before} -> {after}");
        assert_eq!(after, MIN_CWND as usize);
        let (before, after) = cwnd_under_delay(10_000);
        assert!(after > before, "below target: {before} -> {after}");
    }

    #[test]
    fn base_delay_history_expires_after_two_minutes() {
        let mut h = DelayHistory::new(0);
        h.add(500, 0);
        h.add(9000, 61_000_000);
        assert_eq!(h.base(), Some(500));
        h.add(9000, 122_000_000);
        assert_eq!(h.base(), Some(9000));
        assert_eq!(h.queuing_delay(), Some(0));
        // Clock wrap: samples near u32::MAX and just past it.
        let mut w = DelayHistory::new(0);
        w.add(u32::MAX - 10, 0);
        w.add(5, 1);
        assert_eq!(w.base(), Some(u32::MAX - 10));
        assert_eq!(w.queuing_delay(), Some(0));
    }

    #[test]
    fn send_buffer_is_bounded() {
        let (mut a, _b) = pair(0);
        let big = vec![0u8; SEND_BUFFER + 10];
        assert_eq!(a.write(&big), SEND_BUFFER);
        assert_eq!(a.write(b"more"), 0);
        a.close();
        assert_eq!(a.send_capacity(), 0);
    }
}
