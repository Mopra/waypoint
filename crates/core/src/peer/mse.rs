//! Pure: RC4, 768-bit Diffie-Hellman and the MSE/PE handshake state machine.
//!
//! Message Stream Encryption (also called Protocol Encryption) is the de facto
//! peer encryption standard from Vuze/Azureus, as implemented by libtorrent:
//!
//! ```text
//! 1 A->B: Ya, PadA
//! 2 B->A: Yb, PadB
//! 3 A->B: HASH('req1', S), HASH('req2', SKEY) xor HASH('req3', S),
//!         ENCRYPT(VC, crypto_provide, len(PadC), PadC, len(IA)), ENCRYPT(IA)
//! 4 B->A: ENCRYPT(VC, crypto_select, len(PadD), PadD), ENCRYPT2(payload)
//! 5 A->B: ENCRYPT2(payload)
//! ```
//!
//! `S` is the shared DH secret as 96 big endian bytes, `SKEY` is the info hash,
//! `HASH` is SHA-1 over the concatenated arguments. A encrypts with
//! `HASH('keyA', S, SKEY)` and B with `HASH('keyB', S, SKEY)`, both RC4 with
//! the first 1024 keystream bytes discarded. `VC` is 8 zero bytes. All
//! integers on the wire are big endian.
//!
//! Both roles are state machines: bytes in, bytes out, no IO. Input may arrive
//! in fragments of any size. Every scan and buffer is bounded, the whole
//! handshake by [`MAX_HANDSHAKE_BYTES`].
//!
//! Randomness comes in through the `random: &[u8; 128]` argument of
//! [`Initiator::new`] and [`Receiver::new`], laid out the same for both roles:
//!
//! - bytes 0 to 95: the DH private key, a 768-bit big endian exponent.
//! - bytes 96 and 97: big endian u16, modulo 513, is the length of PadA or PadB.
//! - bytes 98 and 99: big endian u16, modulo 513, is the length of PadC or PadD.
//! - bytes 100 to 127: an RC4 key whose keystream (no discard) is the content
//!   of PadA or PadB. PadC and PadD are zero bytes, as the spec asks; they are
//!   encrypted on the wire anyway.
//!
//! The modulo gives a tiny bias towards short pads, which is harmless here.
//!
//! Security, stated plainly: this is obfuscation against passive inspection,
//! not modern confidentiality. RC4 is broken, 768-bit DH is weak, nothing
//! authenticates the peer, and this code is **not constant time** (neither the
//! modular exponentiation nor RC4).
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

use std::fmt;

use sha1::{Digest, Sha1};

use crate::id::InfoHash;

// Wire constants

/// Bytes in a DH public key or shared secret.
const KEY_LEN: usize = 96;
/// Largest PadA, PadB, PadC or PadD.
const PAD_MAX: usize = 512;
/// Length of the verification constant.
const VC_LEN: usize = 8;
/// Bytes of keystream discarded after keying RC4.
const RC4_DISCARD: usize = 1024;
/// crypto_provide and crypto_select bit for plaintext.
const CRYPTO_PLAINTEXT: u32 = 0x01;
/// crypto_provide and crypto_select bit for RC4.
const CRYPTO_RC4: u32 = 0x02;
/// The receiver must find HASH('req1', S) within this many bytes after Ya.
const RECEIVER_SYNC_WINDOW: usize = PAD_MAX + 20;
/// The initiator must find ENCRYPT(VC) within this many bytes counted from the
/// first byte of Yb (Yb, at most 512 bytes of PadB, then VC).
const INITIATOR_SYNC_WINDOW: usize = KEY_LEN + PAD_MAX + VC_LEN;
/// The plaintext BitTorrent handshake prefix.
const PLAINTEXT_PREFIX: &[u8; 20] = b"\x13BitTorrent protocol";

/// Bound on handshake bytes read before giving up: the largest receiver side
/// handshake (Ya, PadA, two hashes, VC, provide, PadC with its length, and an
/// initial payload of at most 65535 bytes with its length). The initiator side
/// is far smaller and bounded by its own sync window and PadD.
pub const MAX_HANDSHAKE_BYTES: usize =
    KEY_LEN + PAD_MAX + 20 + 20 + VC_LEN + 4 + 2 + PAD_MAX + 2 + u16::MAX as usize;

// RC4

/// The RC4 stream cipher, written by hand.
#[derive(Clone)]
pub struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl fmt::Debug for Rc4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Rc4 { .. }")
    }
}

impl Rc4 {
    /// Keys a new cipher. An empty key is treated as a single zero byte.
    pub fn new(key: &[u8]) -> Self {
        let key: &[u8] = if key.is_empty() { &[0] } else { key };
        let mut s = [0u8; 256];
        for (k, v) in (0u8..=255).zip(s.iter_mut()) {
            *v = k;
        }
        let mut cipher = Self { s, i: 0, j: 0 };
        let mut j: u8 = 0;
        for (i, &k) in (0u8..=255).zip(key.iter().cycle()) {
            j = j.wrapping_add(cipher.at(i)).wrapping_add(k);
            cipher.s.swap(usize::from(i), usize::from(j));
        }
        cipher
    }

    fn at(&self, k: u8) -> u8 {
        // A u8 index into a 256 byte table is always in bounds.
        self.s.get(usize::from(k)).copied().unwrap_or(0)
    }

    fn next_byte(&mut self) -> u8 {
        self.i = self.i.wrapping_add(1);
        let si = self.at(self.i);
        self.j = self.j.wrapping_add(si);
        let sj = self.at(self.j);
        self.s.swap(usize::from(self.i), usize::from(self.j));
        self.at(si.wrapping_add(sj))
    }

    /// Encrypts or decrypts `buf` in place (RC4 is symmetric).
    pub fn apply(&mut self, buf: &mut [u8]) {
        for b in buf {
            *b ^= self.next_byte();
        }
    }

    /// Drops `n` bytes of keystream.
    pub fn discard(&mut self, n: usize) {
        for _ in 0..n {
            self.next_byte();
        }
    }
}

// 768-bit arithmetic modulo P

const LIMBS: usize = 12;
type Limbs = [u64; LIMBS];

/// The MSE prime P, little endian 64-bit limbs.
const P: Limbs = [
    0x0000000000090563,
    0xF44C42E9A63A3621,
    0xE485B576625E7EC6,
    0x4FE1356D6D51C245,
    0x302B0A6DF25F1437,
    0xEF9519B3CD3A431B,
    0x514A08798E3404DD,
    0x020BBEA63B139B22,
    0x29024E088A67CC74,
    0xC4C6628B80DC1CD1,
    0xC90FDAA22168C234,
    0xFFFFFFFFFFFFFFFF,
];
/// -P^-1 mod 2^64, for Montgomery reduction.
const N0: u64 = 0x6D5D6E6995075BB5;
/// R^2 mod P with R = 2^768, to enter Montgomery form.
const R2: Limbs = [
    0x95F0194046281A8E,
    0xFF0CA2A3D838C985,
    0x6D9F175993AF6D83,
    0xD4C85168A99A751F,
    0x3423ECEE2DDC6158,
    0xD515B23CD4ACE6DD,
    0x112CE56282E51749,
    0x3361BFF33A35E04B,
    0xAFBC083554E85EE3,
    0xA95D0ECBC5679266,
    0x8D001CB98C6F28C7,
    0xA6130C9D54DA3D53,
];

fn limbs_from_be(bytes: &[u8; KEY_LEN]) -> Limbs {
    let mut out = [0u64; LIMBS];
    for (limb, chunk) in out.iter_mut().zip(bytes.rchunks_exact(8)) {
        let mut b = [0u8; 8];
        b.copy_from_slice(chunk);
        *limb = u64::from_be_bytes(b);
    }
    out
}

fn limbs_to_be(limbs: &Limbs) -> [u8; KEY_LEN] {
    let mut out = [0u8; KEY_LEN];
    for (chunk, limb) in out.rchunks_exact_mut(8).zip(limbs.iter()) {
        chunk.copy_from_slice(&limb.to_be_bytes());
    }
    out
}

fn less_than(a: &Limbs, b: &Limbs) -> bool {
    for (x, y) in a.iter().rev().zip(b.iter().rev()) {
        if x != y {
            return x < y;
        }
    }
    false
}

/// a -= b, wrapping modulo 2^768.
fn sub_in_place(a: &mut Limbs, b: &Limbs) {
    let mut borrow = false;
    for (x, &y) in a.iter_mut().zip(b.iter()) {
        let (d1, b1) = x.overflowing_sub(y);
        let (d2, b2) = d1.overflowing_sub(u64::from(borrow));
        *x = d2;
        borrow = b1 || b2;
    }
}

/// Montgomery product a * b * R^-1 mod P (CIOS). Inputs must be below P.
fn mont_mul(a: &Limbs, b: &Limbs) -> Limbs {
    let mut t = [0u64; LIMBS + 2];
    for &bi in b {
        let mut carry: u64 = 0;
        for (tj, &aj) in t.iter_mut().zip(a.iter()) {
            let s = u128::from(*tj) + u128::from(aj) * u128::from(bi) + u128::from(carry);
            *tj = s as u64;
            carry = (s >> 64) as u64;
        }
        let s = u128::from(t[LIMBS]) + u128::from(carry);
        t[LIMBS] = s as u64;
        t[LIMBS + 1] = (s >> 64) as u64;

        let m = t[0].wrapping_mul(N0);
        let mut carry: u64 = 0;
        for (tj, &pj) in t.iter_mut().zip(P.iter()) {
            let s = u128::from(*tj) + u128::from(m) * u128::from(pj) + u128::from(carry);
            *tj = s as u64;
            carry = (s >> 64) as u64;
        }
        let s = u128::from(t[LIMBS]) + u128::from(carry);
        t[LIMBS] = s as u64;
        t[LIMBS + 1] = t[LIMBS + 1].wrapping_add((s >> 64) as u64);

        // t[0] is now zero: divide by 2^64.
        t.copy_within(1.., 0);
        t[LIMBS + 1] = 0;
    }
    let mut r = [0u64; LIMBS];
    for (x, &y) in r.iter_mut().zip(t.iter()) {
        *x = y;
    }
    if t[LIMBS] != 0 || !less_than(&r, &P) {
        sub_in_place(&mut r, &P);
    }
    r
}

/// `base ^ exp mod P`, with `base` as 96 big endian bytes and `exp` as big
/// endian bytes of any length. Square and multiply, not constant time.
pub fn mod_pow(base: &[u8; KEY_LEN], exp: &[u8]) -> [u8; KEY_LEN] {
    let mut b = limbs_from_be(base);
    // P > 2^767, so a single subtraction reduces any 768-bit value.
    if !less_than(&b, &P) {
        sub_in_place(&mut b, &P);
    }
    let base_m = mont_mul(&b, &R2);
    let mut one = [0u64; LIMBS];
    one[0] = 1;
    let mut acc = mont_mul(&one, &R2);
    for &byte in exp {
        for bit in (0..8).rev() {
            acc = mont_mul(&acc, &acc);
            if (byte >> bit) & 1 == 1 {
                acc = mont_mul(&acc, &base_m);
            }
        }
    }
    limbs_to_be(&mont_mul(&acc, &one))
}

/// Our DH public key `G ^ private mod P` with G = 2.
pub fn dh_public(private: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    let mut g = [0u8; KEY_LEN];
    g[KEY_LEN - 1] = 2;
    mod_pow(&g, private)
}

/// The shared secret `peer_public ^ private mod P`. Rejects degenerate keys
/// (below 2, or P - 1 and above).
pub fn dh_secret(
    peer_public: &[u8; KEY_LEN],
    private: &[u8; KEY_LEN],
) -> Result<[u8; KEY_LEN], MseError> {
    let y = limbs_from_be(peer_public);
    let mut two = [0u64; LIMBS];
    two[0] = 2;
    let mut p_minus_1 = P;
    p_minus_1[0] -= 1;
    if less_than(&y, &two) || !less_than(&y, &p_minus_1) {
        return Err(MseError::BadPublicKey);
    }
    Ok(mod_pow(peer_public, private))
}

// Public types

/// Which encryption the user allows on peer connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionPolicy {
    /// RC4 only. Plaintext is never offered or accepted.
    Require,
    /// Offer RC4 and plaintext, select RC4 when the peer offers it.
    Prefer,
}

/// The stream method both sides agreed on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoMethod {
    /// The payload stream after the handshake is plaintext.
    Plaintext,
    /// The payload stream is RC4 encrypted.
    Rc4,
}

/// A finished handshake.
#[derive(Debug)]
pub struct Established {
    /// The agreed method.
    pub method: CryptoMethod,
    /// Cipher for bytes we send; `None` for plaintext.
    pub encrypt: Option<Rc4>,
    /// Cipher for bytes we receive; `None` for plaintext.
    pub decrypt: Option<Rc4>,
    /// The torrent of this connection.
    pub info_hash: InfoHash,
    /// IA from the initiator, already decrypted (receiver side; empty on the initiator side).
    pub initial_payload: Vec<u8>,
    /// Bytes after the handshake, already decrypted.
    pub leftover: Vec<u8>,
}

/// Result of feeding bytes to a handshake.
#[derive(Debug)]
pub struct Progress {
    /// Bytes to write to the peer now (may be empty).
    pub send: Vec<u8>,
    /// Set once the handshake is complete.
    pub done: Option<Established>,
}

/// Why an MSE handshake failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MseError {
    /// The peer's DH public key is degenerate.
    BadPublicKey,
    /// HASH('req1', S) or ENCRYPT(VC) was not found within its window.
    SyncNotFound,
    /// No known torrent matches the obfuscated info hash.
    UnknownInfoHash,
    /// The decrypted verification constant is not zero.
    BadVerification,
    /// A PadC or PadD length above 512.
    BadPadLength,
    /// crypto_select is not exactly one method that we offered.
    BadSelect,
    /// The peer offers no method we accept.
    NoCommonMethod,
    /// Plaintext was offered or selected, but the policy requires RC4.
    PlaintextNotAllowed,
    /// Our initial payload is longer than 65535 bytes.
    PayloadTooLarge,
    /// More than MAX_HANDSHAKE_BYTES without finishing.
    TooLong,
    /// `feed` was called on an initiator before `start`.
    NotStarted,
    /// `feed` was called after the handshake finished.
    Finished,
    /// `feed` was called after an earlier error.
    Failed,
}

impl fmt::Display for MseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::BadPublicKey => "degenerate DH public key",
            Self::SyncNotFound => "MSE synchronisation marker not found",
            Self::UnknownInfoHash => "no known torrent matches the MSE request",
            Self::BadVerification => "bad MSE verification constant",
            Self::BadPadLength => "MSE pad length above 512",
            Self::BadSelect => "invalid MSE crypto_select",
            Self::NoCommonMethod => "no common MSE crypto method",
            Self::PlaintextNotAllowed => "peer wants plaintext but encryption is required",
            Self::PayloadTooLarge => "MSE initial payload above 65535 bytes",
            Self::TooLong => "MSE handshake too long",
            Self::NotStarted => "MSE initiator not started",
            Self::Finished => "MSE handshake already finished",
            Self::Failed => "MSE handshake already failed",
        };
        f.write_str(s)
    }
}

impl std::error::Error for MseError {}

/// True when `first` starts with a plaintext BitTorrent handshake
/// (byte 19 then "BitTorrent protocol"). Needs at least 20 bytes.
pub fn is_plaintext_handshake(first: &[u8]) -> bool {
    first.starts_with(PLAINTEXT_PREFIX)
}

// Shared helpers

fn hash(parts: &[&[u8]]) -> [u8; 20] {
    let mut h = Sha1::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn cipher(name: &[u8], secret: &[u8; KEY_LEN], info_hash: &InfoHash) -> Rc4 {
    let mut c = Rc4::new(&hash(&[name, secret, info_hash.as_bytes()]));
    c.discard(RC4_DISCARD);
    c
}

fn xor20(a: &[u8; 20], b: &[u8; 20]) -> [u8; 20] {
    let mut out = [0u8; 20];
    for ((o, x), y) in out.iter_mut().zip(a).zip(b) {
        *o = x ^ y;
    }
    out
}

/// Copies `N` bytes of `src` starting at `at`, zero filling past the end.
fn array_at<const N: usize>(src: &[u8], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    for (o, s) in out.iter_mut().zip(src.iter().skip(at)) {
        *o = *s;
    }
    out
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn provide_bits(policy: EncryptionPolicy) -> u32 {
    match policy {
        EncryptionPolicy::Require => CRYPTO_RC4,
        EncryptionPolicy::Prefer => CRYPTO_RC4 | CRYPTO_PLAINTEXT,
    }
}

/// What a role takes from its 128 random bytes.
struct RandomPlan {
    private: [u8; KEY_LEN],
    /// PadA or PadB content.
    pad1: Vec<u8>,
    /// PadC or PadD length.
    pad2_len: u16,
}

impl RandomPlan {
    fn new(random: &[u8; 128]) -> Self {
        let private = array_at::<KEY_LEN>(random, 0);
        let pad1_len = usize::from(u16::from_be_bytes(array_at::<2>(random, 96))) % (PAD_MAX + 1);
        let pad2_len = u16::from_be_bytes(array_at::<2>(random, 98)) % (PAD_MAX as u16 + 1);
        let seed = array_at::<28>(random, 100);
        let mut pad1 = vec![0u8; pad1_len];
        Rc4::new(&seed).apply(&mut pad1);
        Self {
            private,
            pad1,
            pad2_len,
        }
    }
}

/// Input buffer with a running count of handshake bytes consumed.
#[derive(Default)]
struct Input {
    buf: Vec<u8>,
    consumed: usize,
}

impl Input {
    /// Removes and returns the first `n` bytes, or `None` if fewer are buffered.
    fn take(&mut self, n: usize) -> Option<Vec<u8>> {
        if self.buf.len() < n {
            return None;
        }
        self.consumed = self.consumed.saturating_add(n);
        Some(self.buf.drain(..n).collect())
    }

    fn rest(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buf)
    }

    fn check_bound(&self) -> Result<(), MseError> {
        if self.consumed.saturating_add(self.buf.len()) > MAX_HANDSHAKE_BYTES {
            Err(MseError::TooLong)
        } else {
            Ok(())
        }
    }
}

fn finish(
    method: CryptoMethod,
    encrypt: Rc4,
    mut decrypt: Rc4,
    info_hash: InfoHash,
    initial_payload: Vec<u8>,
    mut leftover: Vec<u8>,
) -> Established {
    match method {
        CryptoMethod::Rc4 => {
            decrypt.apply(&mut leftover);
            Established {
                method,
                encrypt: Some(encrypt),
                decrypt: Some(decrypt),
                info_hash,
                initial_payload,
                leftover,
            }
        }
        CryptoMethod::Plaintext => Established {
            method,
            encrypt: None,
            decrypt: None,
            info_hash,
            initial_payload,
            leftover,
        },
    }
}

// Initiator (A)

enum IStage {
    New,
    AwaitYb,
    AwaitVc {
        encrypt: Rc4,
        decrypt: Rc4,
        pattern: [u8; VC_LEN],
    },
    AwaitSelect {
        encrypt: Rc4,
        decrypt: Rc4,
    },
    AwaitPadD {
        encrypt: Rc4,
        decrypt: Rc4,
        method: CryptoMethod,
        len: usize,
    },
    Done,
    Failed,
}

/// The connecting side of an MSE handshake.
pub struct Initiator {
    info_hash: InfoHash,
    policy: EncryptionPolicy,
    provide: u32,
    plan: RandomPlan,
    initial_payload: Vec<u8>,
    input: Input,
    stage: IStage,
}

impl Initiator {
    /// Prepares a handshake for `info_hash`. `initial_payload` (IA, usually
    /// the plaintext BitTorrent handshake) is sent encrypted in step 3.
    pub fn new(
        info_hash: InfoHash,
        policy: EncryptionPolicy,
        random: &[u8; 128],
        initial_payload: Vec<u8>,
    ) -> Self {
        Self {
            info_hash,
            policy,
            provide: provide_bits(policy),
            plan: RandomPlan::new(random),
            initial_payload,
            input: Input::default(),
            stage: IStage::New,
        }
    }

    #[cfg(test)]
    fn with_provide(mut self, provide: u32) -> Self {
        self.provide = provide;
        self
    }

    /// Returns the first message, Ya followed by PadA. Call once, before `feed`.
    pub fn start(&mut self) -> Vec<u8> {
        if !matches!(self.stage, IStage::New) {
            return Vec::new();
        }
        self.stage = IStage::AwaitYb;
        let mut out = dh_public(&self.plan.private).to_vec();
        out.extend_from_slice(&self.plan.pad1);
        self.input.consumed = 0;
        out
    }

    /// Feeds bytes from the peer. Returns bytes to send and, at the end, the
    /// established stream. Any error is final.
    pub fn feed(&mut self, input: &[u8]) -> Result<Progress, MseError> {
        match self.stage {
            IStage::New => return Err(MseError::NotStarted),
            IStage::Done => return Err(MseError::Finished),
            IStage::Failed => return Err(MseError::Failed),
            _ => {}
        }
        self.input.buf.extend_from_slice(input);
        let result = self.step();
        if result.is_err() {
            self.stage = IStage::Failed;
            self.input = Input::default();
        }
        result
    }

    fn step(&mut self) -> Result<Progress, MseError> {
        let mut send = Vec::new();
        loop {
            match std::mem::replace(&mut self.stage, IStage::Failed) {
                IStage::AwaitYb => {
                    let Some(yb) = self.input.take(KEY_LEN) else {
                        self.stage = IStage::AwaitYb;
                        break;
                    };
                    let yb = array_at::<KEY_LEN>(&yb, 0);
                    let secret = dh_secret(&yb, &self.plan.private)?;
                    let mut encrypt = cipher(b"keyA", &secret, &self.info_hash);
                    let mut decrypt = cipher(b"keyB", &secret, &self.info_hash);
                    let ia_len = u16::try_from(self.initial_payload.len())
                        .map_err(|_| MseError::PayloadTooLarge)?;

                    send.extend_from_slice(&hash(&[b"req1", &secret]));
                    send.extend_from_slice(&xor20(
                        &hash(&[b"req2", self.info_hash.as_bytes()]),
                        &hash(&[b"req3", &secret]),
                    ));
                    let pad_c = usize::from(self.plan.pad2_len);
                    let mut plain =
                        Vec::with_capacity(VC_LEN + 8 + pad_c + self.initial_payload.len());
                    plain.extend_from_slice(&[0u8; VC_LEN]);
                    plain.extend_from_slice(&self.provide.to_be_bytes());
                    plain.extend_from_slice(&self.plan.pad2_len.to_be_bytes());
                    plain.resize(plain.len() + pad_c, 0);
                    plain.extend_from_slice(&ia_len.to_be_bytes());
                    plain.extend_from_slice(&self.initial_payload);
                    encrypt.apply(&mut plain);
                    send.extend_from_slice(&plain);
                    self.initial_payload = Vec::new();

                    let mut pattern = [0u8; VC_LEN];
                    decrypt.apply(&mut pattern);
                    self.stage = IStage::AwaitVc {
                        encrypt,
                        decrypt,
                        pattern,
                    };
                }
                IStage::AwaitVc {
                    encrypt,
                    decrypt,
                    pattern,
                } => {
                    // The buffer now starts right after Yb.
                    let window = INITIATOR_SYNC_WINDOW - KEY_LEN;
                    let searchable = self.input.buf.get(..window).unwrap_or(&self.input.buf);
                    match find(searchable, &pattern) {
                        Some(pos) => {
                            self.input
                                .take(pos + VC_LEN)
                                .ok_or(MseError::SyncNotFound)?;
                            self.stage = IStage::AwaitSelect { encrypt, decrypt };
                        }
                        None if self.input.buf.len() >= window => {
                            return Err(MseError::SyncNotFound);
                        }
                        None => {
                            self.stage = IStage::AwaitVc {
                                encrypt,
                                decrypt,
                                pattern,
                            };
                            break;
                        }
                    }
                }
                IStage::AwaitSelect {
                    encrypt,
                    mut decrypt,
                } => {
                    let Some(mut head) = self.input.take(6) else {
                        self.stage = IStage::AwaitSelect { encrypt, decrypt };
                        break;
                    };
                    decrypt.apply(&mut head);
                    let select = u32::from_be_bytes(array_at::<4>(&head, 0));
                    let len = usize::from(u16::from_be_bytes(array_at::<2>(&head, 4)));
                    let method = match select {
                        CRYPTO_RC4 => CryptoMethod::Rc4,
                        CRYPTO_PLAINTEXT if self.policy == EncryptionPolicy::Require => {
                            return Err(MseError::PlaintextNotAllowed);
                        }
                        CRYPTO_PLAINTEXT => CryptoMethod::Plaintext,
                        _ => return Err(MseError::BadSelect),
                    };
                    if select & self.provide == 0 {
                        return Err(MseError::BadSelect);
                    }
                    if len > PAD_MAX {
                        return Err(MseError::BadPadLength);
                    }
                    self.stage = IStage::AwaitPadD {
                        encrypt,
                        decrypt,
                        method,
                        len,
                    };
                }
                IStage::AwaitPadD {
                    encrypt,
                    mut decrypt,
                    method,
                    len,
                } => {
                    let Some(mut pad) = self.input.take(len) else {
                        self.stage = IStage::AwaitPadD {
                            encrypt,
                            decrypt,
                            method,
                            len,
                        };
                        break;
                    };
                    decrypt.apply(&mut pad);
                    let leftover = self.input.rest();
                    self.stage = IStage::Done;
                    let est = finish(
                        method,
                        encrypt,
                        decrypt,
                        self.info_hash,
                        Vec::new(),
                        leftover,
                    );
                    return Ok(Progress {
                        send,
                        done: Some(est),
                    });
                }
                IStage::New | IStage::Done | IStage::Failed => return Err(MseError::Failed),
            }
        }
        self.input.check_bound()?;
        Ok(Progress { send, done: None })
    }
}

// Receiver (B)

enum RStage {
    AwaitYa,
    AwaitReq1 {
        secret: [u8; KEY_LEN],
    },
    AwaitReq23 {
        secret: [u8; KEY_LEN],
    },
    AwaitProvide {
        info_hash: InfoHash,
        encrypt: Rc4,
        decrypt: Rc4,
    },
    AwaitPadC {
        info_hash: InfoHash,
        encrypt: Rc4,
        decrypt: Rc4,
        method: CryptoMethod,
        len: usize,
    },
    AwaitIa {
        info_hash: InfoHash,
        encrypt: Rc4,
        decrypt: Rc4,
        method: CryptoMethod,
        len: usize,
    },
    Done,
    Failed,
}

/// The accepting side of an MSE handshake.
pub struct Receiver {
    known: Vec<InfoHash>,
    policy: EncryptionPolicy,
    plan: RandomPlan,
    input: Input,
    stage: RStage,
    #[cfg(test)]
    force_select: Option<CryptoMethod>,
}

impl Receiver {
    /// Prepares to accept a handshake for any torrent in `known`.
    pub fn new(known: Vec<InfoHash>, policy: EncryptionPolicy, random: &[u8; 128]) -> Self {
        Self {
            known,
            policy,
            plan: RandomPlan::new(random),
            input: Input::default(),
            stage: RStage::AwaitYa,
            #[cfg(test)]
            force_select: None,
        }
    }

    #[cfg(test)]
    fn with_forced_select(mut self, method: CryptoMethod) -> Self {
        self.force_select = Some(method);
        self
    }

    fn select(&self, provide: u32) -> Result<CryptoMethod, MseError> {
        #[cfg(test)]
        if let Some(m) = self.force_select {
            return Ok(m);
        }
        if provide & CRYPTO_RC4 != 0 {
            Ok(CryptoMethod::Rc4)
        } else if provide & CRYPTO_PLAINTEXT != 0 {
            match self.policy {
                EncryptionPolicy::Require => Err(MseError::PlaintextNotAllowed),
                EncryptionPolicy::Prefer => Ok(CryptoMethod::Plaintext),
            }
        } else {
            Err(MseError::NoCommonMethod)
        }
    }

    /// Feeds bytes from the peer, starting with its very first byte. Returns
    /// bytes to send and, at the end, the established stream. Any error is final.
    pub fn feed(&mut self, input: &[u8]) -> Result<Progress, MseError> {
        match self.stage {
            RStage::Done => return Err(MseError::Finished),
            RStage::Failed => return Err(MseError::Failed),
            _ => {}
        }
        self.input.buf.extend_from_slice(input);
        let result = self.step();
        if result.is_err() {
            self.stage = RStage::Failed;
            self.input = Input::default();
        }
        result
    }

    fn step(&mut self) -> Result<Progress, MseError> {
        let mut send = Vec::new();
        loop {
            match std::mem::replace(&mut self.stage, RStage::Failed) {
                RStage::AwaitYa => {
                    let Some(ya) = self.input.take(KEY_LEN) else {
                        self.stage = RStage::AwaitYa;
                        break;
                    };
                    let ya = array_at::<KEY_LEN>(&ya, 0);
                    let secret = dh_secret(&ya, &self.plan.private)?;
                    send.extend_from_slice(&dh_public(&self.plan.private));
                    send.extend_from_slice(&self.plan.pad1);
                    self.stage = RStage::AwaitReq1 { secret };
                }
                RStage::AwaitReq1 { secret } => {
                    // The buffer now starts right after Ya.
                    let req1 = hash(&[b"req1", &secret]);
                    let searchable = self
                        .input
                        .buf
                        .get(..RECEIVER_SYNC_WINDOW)
                        .unwrap_or(&self.input.buf);
                    match find(searchable, &req1) {
                        Some(pos) => {
                            self.input.take(pos + 20).ok_or(MseError::SyncNotFound)?;
                            self.stage = RStage::AwaitReq23 { secret };
                        }
                        None if self.input.buf.len() >= RECEIVER_SYNC_WINDOW => {
                            return Err(MseError::SyncNotFound);
                        }
                        None => {
                            self.stage = RStage::AwaitReq1 { secret };
                            break;
                        }
                    }
                }
                RStage::AwaitReq23 { secret } => {
                    let Some(obf) = self.input.take(20) else {
                        self.stage = RStage::AwaitReq23 { secret };
                        break;
                    };
                    let req2 = xor20(&array_at::<20>(&obf, 0), &hash(&[b"req3", &secret]));
                    let info_hash = self
                        .known
                        .iter()
                        .find(|ih| hash(&[b"req2", ih.as_bytes()]) == req2)
                        .copied()
                        .ok_or(MseError::UnknownInfoHash)?;
                    self.stage = RStage::AwaitProvide {
                        info_hash,
                        encrypt: cipher(b"keyB", &secret, &info_hash),
                        decrypt: cipher(b"keyA", &secret, &info_hash),
                    };
                }
                RStage::AwaitProvide {
                    info_hash,
                    encrypt,
                    mut decrypt,
                } => {
                    let Some(mut head) = self.input.take(VC_LEN + 6) else {
                        self.stage = RStage::AwaitProvide {
                            info_hash,
                            encrypt,
                            decrypt,
                        };
                        break;
                    };
                    decrypt.apply(&mut head);
                    if array_at::<VC_LEN>(&head, 0) != [0u8; VC_LEN] {
                        return Err(MseError::BadVerification);
                    }
                    let provide = u32::from_be_bytes(array_at::<4>(&head, VC_LEN));
                    let len = usize::from(u16::from_be_bytes(array_at::<2>(&head, VC_LEN + 4)));
                    if len > PAD_MAX {
                        return Err(MseError::BadPadLength);
                    }
                    let method = self.select(provide)?;
                    self.stage = RStage::AwaitPadC {
                        info_hash,
                        encrypt,
                        decrypt,
                        method,
                        len,
                    };
                }
                RStage::AwaitPadC {
                    info_hash,
                    encrypt,
                    mut decrypt,
                    method,
                    len,
                } => {
                    let Some(mut pad) = self.input.take(len + 2) else {
                        self.stage = RStage::AwaitPadC {
                            info_hash,
                            encrypt,
                            decrypt,
                            method,
                            len,
                        };
                        break;
                    };
                    decrypt.apply(&mut pad);
                    let ia_len = usize::from(u16::from_be_bytes(array_at::<2>(&pad, len)));
                    self.stage = RStage::AwaitIa {
                        info_hash,
                        encrypt,
                        decrypt,
                        method,
                        len: ia_len,
                    };
                }
                RStage::AwaitIa {
                    info_hash,
                    mut encrypt,
                    mut decrypt,
                    method,
                    len,
                } => {
                    let Some(mut ia) = self.input.take(len) else {
                        self.stage = RStage::AwaitIa {
                            info_hash,
                            encrypt,
                            decrypt,
                            method,
                            len,
                        };
                        break;
                    };
                    decrypt.apply(&mut ia);

                    let select = match method {
                        CryptoMethod::Rc4 => CRYPTO_RC4,
                        CryptoMethod::Plaintext => CRYPTO_PLAINTEXT,
                    };
                    let pad_d = usize::from(self.plan.pad2_len);
                    let mut reply = Vec::with_capacity(VC_LEN + 6 + pad_d);
                    reply.extend_from_slice(&[0u8; VC_LEN]);
                    reply.extend_from_slice(&select.to_be_bytes());
                    reply.extend_from_slice(&self.plan.pad2_len.to_be_bytes());
                    reply.resize(reply.len() + pad_d, 0);
                    encrypt.apply(&mut reply);
                    send.extend_from_slice(&reply);

                    let leftover = self.input.rest();
                    self.stage = RStage::Done;
                    let est = finish(method, encrypt, decrypt, info_hash, ia, leftover);
                    return Ok(Progress {
                        send,
                        done: Some(est),
                    });
                }
                RStage::Done | RStage::Failed => return Err(MseError::Failed),
            }
        }
        self.input.check_bound()?;
        Ok(Progress { send, done: None })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::Rng;

    fn random(rng: &mut Rng) -> [u8; 128] {
        let mut r = [0u8; 128];
        rng.fill(&mut r);
        r
    }

    #[test]
    fn montgomery_constants() {
        // N0 * P[0] == -1 mod 2^64.
        assert_eq!(N0.wrapping_mul(P[0]), u64::MAX);
        // R2 really is R^2 mod P: converting 1 in and out gives 1.
        let mut one = [0u64; LIMBS];
        one[0] = 1;
        let r = mont_mul(&one, &R2);
        assert_eq!(mont_mul(&r, &one), one);
    }

    #[test]
    fn rejects_degenerate_public_keys() {
        let private = [7u8; 96];
        let mut y = [0u8; 96];
        assert_eq!(dh_secret(&y, &private), Err(MseError::BadPublicKey));
        y[95] = 1;
        assert_eq!(dh_secret(&y, &private), Err(MseError::BadPublicKey));
        let mut p_minus_1 = limbs_to_be(&P);
        p_minus_1[95] -= 1;
        assert_eq!(dh_secret(&p_minus_1, &private), Err(MseError::BadPublicKey));
        assert_eq!(
            dh_secret(&[0xff; 96], &private),
            Err(MseError::BadPublicKey)
        );
        y[95] = 2;
        assert!(dh_secret(&y, &private).is_ok());
    }

    fn run(
        init: &mut Initiator,
        recv: &mut Receiver,
    ) -> (Result<Established, MseError>, Result<Established, MseError>) {
        let mut to_b = init.start();
        let mut a_done = None;
        let mut b_done = None;
        for _ in 0..10 {
            if b_done.is_none() && !to_b.is_empty() {
                match recv.feed(&std::mem::take(&mut to_b)) {
                    Ok(p) => {
                        if let Some(d) = p.done {
                            b_done = Some(Ok(d));
                        }
                        if a_done.is_none() {
                            match init.feed(&p.send) {
                                Ok(q) => {
                                    to_b = q.send;
                                    if let Some(d) = q.done {
                                        a_done = Some(Ok(d));
                                    }
                                }
                                Err(e) => a_done = Some(Err(e)),
                            }
                        }
                    }
                    Err(e) => b_done = Some(Err(e)),
                }
            }
            if a_done.is_some() && b_done.is_some() {
                break;
            }
        }
        (
            a_done.unwrap_or(Err(MseError::Failed)),
            b_done.unwrap_or(Err(MseError::Failed)),
        )
    }

    #[test]
    fn plaintext_selected_under_prefer() {
        let mut rng = Rng::new(11);
        let ih = InfoHash([3; 20]);
        let mut a = Initiator::new(
            ih,
            EncryptionPolicy::Prefer,
            &random(&mut rng),
            b"ia".to_vec(),
        );
        let mut b = Receiver::new(vec![ih], EncryptionPolicy::Prefer, &random(&mut rng))
            .with_forced_select(CryptoMethod::Plaintext);
        let (ea, eb) = run(&mut a, &mut b);
        let (ea, eb) = (ea.unwrap(), eb.unwrap());
        assert_eq!(ea.method, CryptoMethod::Plaintext);
        assert_eq!(eb.method, CryptoMethod::Plaintext);
        assert!(ea.encrypt.is_none() && eb.decrypt.is_none());
        assert_eq!(eb.initial_payload, b"ia");
    }

    #[test]
    fn plaintext_only_initiator() {
        let mut rng = Rng::new(12);
        let ih = InfoHash([4; 20]);
        // Receiver Prefer accepts a plaintext only offer.
        let mut a = Initiator::new(ih, EncryptionPolicy::Prefer, &random(&mut rng), Vec::new())
            .with_provide(CRYPTO_PLAINTEXT);
        let mut b = Receiver::new(vec![ih], EncryptionPolicy::Prefer, &random(&mut rng));
        let (ea, eb) = run(&mut a, &mut b);
        assert_eq!(ea.unwrap().method, CryptoMethod::Plaintext);
        assert_eq!(eb.unwrap().method, CryptoMethod::Plaintext);
        // Receiver Require refuses it.
        let mut a = Initiator::new(ih, EncryptionPolicy::Prefer, &random(&mut rng), Vec::new())
            .with_provide(CRYPTO_PLAINTEXT);
        let mut b = Receiver::new(vec![ih], EncryptionPolicy::Require, &random(&mut rng));
        let (_, eb) = run(&mut a, &mut b);
        assert_eq!(eb.unwrap_err(), MseError::PlaintextNotAllowed);
        // Nothing offered at all.
        let mut a = Initiator::new(ih, EncryptionPolicy::Prefer, &random(&mut rng), Vec::new())
            .with_provide(0x10);
        let mut b = Receiver::new(vec![ih], EncryptionPolicy::Prefer, &random(&mut rng));
        let (_, eb) = run(&mut a, &mut b);
        assert_eq!(eb.unwrap_err(), MseError::NoCommonMethod);
    }

    #[test]
    fn plaintext_selected_under_require_fails() {
        let mut rng = Rng::new(13);
        let ih = InfoHash([5; 20]);
        let mut a = Initiator::new(ih, EncryptionPolicy::Require, &random(&mut rng), Vec::new());
        let mut b = Receiver::new(vec![ih], EncryptionPolicy::Prefer, &random(&mut rng))
            .with_forced_select(CryptoMethod::Plaintext);
        let (ea, _) = run(&mut a, &mut b);
        assert_eq!(ea.unwrap_err(), MseError::PlaintextNotAllowed);
        // Errors are final.
        assert_eq!(a.feed(b"x").unwrap_err(), MseError::Failed);
    }

    #[test]
    fn plaintext_prefix() {
        let mut hs = PLAINTEXT_PREFIX.to_vec();
        assert!(is_plaintext_handshake(&hs));
        hs.extend_from_slice(&[0; 48]);
        assert!(is_plaintext_handshake(&hs));
        assert!(!is_plaintext_handshake(&hs[..19]));
        assert!(!is_plaintext_handshake(&[0u8; 96]));
    }

    #[test]
    fn feed_before_start_and_after_done() {
        let ih = InfoHash([1; 20]);
        let mut a = Initiator::new(ih, EncryptionPolicy::Require, &[1; 128], Vec::new());
        assert_eq!(a.feed(&[0; 4]).unwrap_err(), MseError::NotStarted);
        let mut b = Receiver::new(vec![ih], EncryptionPolicy::Require, &[2; 128]);
        let (ea, eb) = run(&mut a, &mut b);
        assert!(ea.is_ok() && eb.is_ok());
        assert_eq!(a.feed(&[0]).unwrap_err(), MseError::Finished);
        assert_eq!(b.feed(&[0]).unwrap_err(), MseError::Finished);
        assert!(a.start().is_empty());
    }

    #[test]
    fn oversized_initial_payload() {
        let ih = InfoHash([1; 20]);
        let mut a = Initiator::new(ih, EncryptionPolicy::Require, &[1; 128], vec![0; 70_000]);
        let mut b = Receiver::new(vec![ih], EncryptionPolicy::Require, &[2; 128]);
        let (ea, _) = run(&mut a, &mut b);
        assert_eq!(ea.unwrap_err(), MseError::PayloadTooLarge);
    }
}
