//! Pure: bitfields, piece and block sizes, and the piece picker (rarest first, partial
//! pieces first, request bookkeeping, timeouts and endgame), with time and randomness passed in.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use crate::limits::{BLOCK_SIZE, REQUEST_TIMEOUT};
use crate::peer::BlockRef;

/// Errors from bitfield parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PiecesError {
    /// The byte length does not match the piece count.
    WrongLength {
        /// Bytes needed for the piece count.
        expected: usize,
        /// Bytes received.
        got: usize,
    },
    /// A bit past the last piece is set.
    SpareBitsSet,
}

impl fmt::Display for PiecesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongLength { expected, got } => {
                write!(f, "bitfield is {got} bytes, expected {expected}")
            }
            Self::SpareBitsSet => write!(f, "bitfield has spare bits set"),
        }
    }
}

impl std::error::Error for PiecesError {}

/// One bit per piece, most significant bit of the first byte is piece 0 (BEP 3).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Bitfield {
    bytes: Vec<u8>,
    len: u32,
    ones: u32,
}

fn byte_len(len: u32) -> usize {
    len.div_ceil(8) as usize
}

fn mask(i: u32) -> u8 {
    0x80 >> (i % 8)
}

impl Bitfield {
    /// All bits clear.
    pub fn new(len: u32) -> Self {
        Self {
            bytes: vec![0; byte_len(len)],
            len,
            ones: 0,
        }
    }

    /// All bits set.
    pub fn full(len: u32) -> Self {
        let mut bytes = vec![0xFF; byte_len(len)];
        if !len.is_multiple_of(8)
            && let Some(last) = bytes.last_mut()
        {
            *last = !(0xFFu8 >> (len % 8));
        }
        Self {
            bytes,
            len,
            ones: len,
        }
    }

    /// Parse wire bytes for `len` pieces. The byte count must match and spare bits must be 0.
    pub fn from_bytes(bytes: &[u8], len: u32) -> Result<Self, PiecesError> {
        let expected = byte_len(len);
        if bytes.len() != expected {
            return Err(PiecesError::WrongLength {
                expected,
                got: bytes.len(),
            });
        }
        if !len.is_multiple_of(8)
            && let Some(last) = bytes.last()
            && last & (0xFFu8 >> (len % 8)) != 0
        {
            return Err(PiecesError::SpareBitsSet);
        }
        let ones = bytes.iter().map(|b| b.count_ones()).sum();
        Ok(Self {
            bytes: bytes.to_vec(),
            len,
            ones,
        })
    }

    /// The wire bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Number of pieces.
    pub fn len(&self) -> u32 {
        self.len
    }

    /// True if there are no pieces at all.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether bit `i` is set; false when out of range.
    pub fn has(&self, i: u32) -> bool {
        i < self.len
            && self
                .bytes
                .get((i / 8) as usize)
                .is_some_and(|b| b & mask(i) != 0)
    }

    /// Set bit `i`; ignored when out of range.
    pub fn set(&mut self, i: u32) {
        if i < self.len
            && !self.has(i)
            && let Some(b) = self.bytes.get_mut((i / 8) as usize)
        {
            *b |= mask(i);
            self.ones += 1;
        }
    }

    /// Clear bit `i`; ignored when out of range.
    pub fn unset(&mut self, i: u32) {
        if self.has(i)
            && let Some(b) = self.bytes.get_mut((i / 8) as usize)
        {
            *b &= !mask(i);
            self.ones -= 1;
        }
    }

    /// Number of set bits.
    pub fn count(&self) -> u32 {
        self.ones
    }

    /// True when every bit is set.
    pub fn is_complete(&self) -> bool {
        self.ones == self.len
    }

    /// Indices of the set bits, ascending.
    pub fn iter_set(&self) -> impl Iterator<Item = u32> + '_ {
        self.bytes
            .iter()
            .enumerate()
            .filter(|(_, b)| **b != 0)
            .flat_map(|(bi, &b)| {
                (0..8u32)
                    .filter(move |k| b & (0x80 >> k) != 0)
                    .map(move |k| (bi as u32) * 8 + k)
            })
    }

    /// True if `self` has any bit that `other` lacks (for example: a peer has a piece we want).
    pub fn has_any_missing_from(&self, other: &Bitfield) -> bool {
        self.bytes.iter().enumerate().any(|(i, b)| {
            let o = other.bytes.get(i).copied().unwrap_or(0);
            b & !o != 0
        })
    }
}

/// Size of piece `index`, or None when out of range. The last piece may be shorter.
pub fn piece_size(total_length: u64, piece_length: u32, index: u32) -> Option<u32> {
    if piece_length == 0 {
        return None;
    }
    let start = u64::from(index).checked_mul(u64::from(piece_length))?;
    if start >= total_length {
        return None;
    }
    let size = (total_length - start).min(u64::from(piece_length));
    u32::try_from(size).ok()
}

/// Number of pieces for a total length.
pub fn piece_count(total_length: u64, piece_length: u32) -> u32 {
    if piece_length == 0 {
        return 0;
    }
    u32::try_from(total_length.div_ceil(u64::from(piece_length))).unwrap_or(u32::MAX)
}

/// Number of blocks of [`BLOCK_SIZE`] in a piece; the last block may be shorter.
pub fn blocks_in_piece(piece_size: u32) -> u32 {
    piece_size.div_ceil(BLOCK_SIZE)
}

/// The `block`th block of piece `index` whose size is `piece_size`, or None when out of range.
pub fn block_ref(index: u32, piece_size: u32, block: u32) -> Option<BlockRef> {
    let begin = block.checked_mul(BLOCK_SIZE)?;
    if begin >= piece_size {
        return None;
    }
    Some(BlockRef {
        index,
        begin,
        length: (piece_size - begin).min(BLOCK_SIZE),
    })
}

/// Identifies one connected peer to the picker and choker.
pub type PeerKey = u64;

/// Pieces picked at random, before rarest first takes over.
pub const RANDOM_FIRST: u32 = 4;

const NOT_FRESH: u32 = u32::MAX;

/// How much a piece is wanted. The engine derives it from file priorities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub enum PiecePriority {
    /// Not wanted: never requested, not counted for completion or interest.
    Skip,
    /// Wanted, picked after High pieces.
    #[default]
    Normal,
    /// Wanted, picked before Normal pieces.
    High,
}

impl PiecePriority {
    /// Bucket level: 0 for Normal, 1 for High, None for Skip.
    fn level(self) -> Option<usize> {
        match self {
            Self::Skip => None,
            Self::Normal => Some(0),
            Self::High => Some(1),
        }
    }

    /// True for every priority except Skip.
    pub fn is_wanted(self) -> bool {
        self != Self::Skip
    }
}

/// Outcome of [`Picker::block_received`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Received {
    /// The piece is now fully received and should be hashed.
    pub piece_complete: Option<u32>,
    /// Endgame duplicates of this block still requested from other peers: send them `cancel`.
    pub cancel_at: Vec<(PeerKey, BlockRef)>,
    /// The block was not wanted: already received, already verified, skipped, or not a
    /// valid block.
    pub duplicate: bool,
}

#[derive(Debug, Clone)]
enum BlockState {
    Wanted,
    /// Who asked for it and when, in ms. More than one entry only in endgame.
    Requested(Vec<(PeerKey, u64)>),
    Received,
}

#[derive(Debug, Clone)]
struct Partial {
    size: u32,
    blocks: Vec<BlockState>,
    wanted: u32,
    received: u32,
}

impl Partial {
    fn new(size: u32) -> Self {
        let n = blocks_in_piece(size);
        Self {
            size,
            blocks: vec![BlockState::Wanted; n as usize],
            wanted: n,
            received: 0,
        }
    }

    fn outstanding(&self) -> bool {
        (self.received as usize) < self.blocks.len()
    }
}

/// Piece picker: availability, priorities, rarest first selection and the block request map.
///
/// Wanted pieces nobody has started sit in buckets by priority level and availability, so a
/// pick walks from the rarest bucket of the highest level and stops at the first pieces the
/// peer has, rather than scanning and sorting every piece. Started pieces live in a small
/// map and are finished first. Skip pieces are in no bucket and never started.
#[derive(Debug, Clone)]
pub struct Picker {
    piece_length: u32,
    total_length: u64,
    piece_count: u32,
    have: Bitfield,
    availability: Vec<u32>,
    priority: Vec<PiecePriority>,
    /// Pieces whose priority is not Skip.
    wanted: Bitfield,
    wanted_have: u32,
    wanted_left_bytes: u64,
    /// Fresh (wanted, not had, not started) pieces: [level][availability] -> pieces.
    buckets: [Vec<Vec<u32>>; 2],
    /// Position of each fresh piece in its bucket, or NOT_FRESH.
    pos: Vec<u32>,
    fresh: u32,
    partial: BTreeMap<u32, Partial>,
    /// Partial pieces that still have wanted blocks, so a pick skips fully requested ones.
    open: BTreeSet<u32>,
    wanted_blocks: u64,
    peers: HashMap<PeerKey, Bitfield>,
}

impl Picker {
    /// A picker for a torrent, starting from the verified pieces in `have`.
    /// Every piece starts at [`PiecePriority::Normal`].
    pub fn new(piece_count: u32, piece_length: u32, total_length: u64, have: &Bitfield) -> Self {
        let mut own = Bitfield::new(piece_count);
        for i in have.iter_set() {
            own.set(i);
        }
        let mut picker = Self {
            piece_length,
            total_length,
            piece_count,
            have: own,
            availability: vec![0; piece_count as usize],
            priority: vec![PiecePriority::Normal; piece_count as usize],
            wanted: Bitfield::new(piece_count),
            wanted_have: 0,
            wanted_left_bytes: 0,
            buckets: [vec![Vec::new()], vec![Vec::new()]],
            pos: vec![NOT_FRESH; piece_count as usize],
            fresh: 0,
            partial: BTreeMap::new(),
            open: BTreeSet::new(),
            wanted_blocks: 0,
            peers: HashMap::new(),
        };
        for i in 0..piece_count {
            let size = picker.size_of(i);
            if size == 0 {
                continue;
            }
            picker.wanted.set(i);
            if picker.have.has(i) {
                picker.wanted_have += 1;
            } else {
                picker.wanted_left_bytes += u64::from(size);
                picker.bucket_insert(i);
            }
        }
        picker
    }

    fn size_of(&self, index: u32) -> u32 {
        piece_size(self.total_length, self.piece_length, index).unwrap_or(0)
    }

    fn avail(&self, index: u32) -> u32 {
        self.availability.get(index as usize).copied().unwrap_or(0)
    }

    /// The priority of piece `index` (Skip when out of range).
    pub fn priority(&self, index: u32) -> PiecePriority {
        self.priority
            .get(index as usize)
            .copied()
            .unwrap_or(PiecePriority::Skip)
    }

    fn bucket_insert(&mut self, index: u32) {
        let Some(level) = self.priority(index).level() else {
            return;
        };
        let a = self.avail(index) as usize;
        let Some(buckets) = self.buckets.get_mut(level) else {
            return;
        };
        if buckets.len() <= a {
            buckets.resize_with(a + 1, Vec::new);
        }
        if let (Some(bucket), Some(p)) = (buckets.get_mut(a), self.pos.get_mut(index as usize)) {
            *p = bucket.len() as u32;
            bucket.push(index);
            self.fresh += 1;
        }
    }

    /// Remove a piece from its bucket; returns whether it was fresh.
    fn bucket_remove(&mut self, index: u32) -> bool {
        let p = self.pos.get(index as usize).copied().unwrap_or(NOT_FRESH);
        if p == NOT_FRESH {
            return false;
        }
        let a = self.avail(index) as usize;
        let Some(bucket) = self
            .priority(index)
            .level()
            .and_then(|l| self.buckets.get_mut(l))
            .and_then(|b| b.get_mut(a))
        else {
            return false;
        };
        if (p as usize) < bucket.len() {
            bucket.swap_remove(p as usize);
            if let Some(&moved) = bucket.get(p as usize)
                && let Some(mp) = self.pos.get_mut(moved as usize)
            {
                *mp = p;
            }
        }
        if let Some(slot) = self.pos.get_mut(index as usize) {
            *slot = NOT_FRESH;
        }
        self.fresh -= 1;
        true
    }

    fn change_avail(&mut self, index: u32, up: bool) {
        let was_fresh = self.bucket_remove(index);
        if let Some(a) = self.availability.get_mut(index as usize) {
            *a = if up {
                a.saturating_add(1)
            } else {
                a.saturating_sub(1)
            };
        }
        if was_fresh {
            self.bucket_insert(index);
        }
    }

    /// Set every piece's priority; callable at any time. Missing entries count as Normal,
    /// extra entries are ignored.
    ///
    /// A piece that becomes Skip is dropped: its requests are returned so the caller can
    /// send `cancel`, its received blocks are forgotten (drop the piece buffer), and later
    /// blocks for it are reported as duplicates. A piece that stops being Skip becomes
    /// pickable again.
    pub fn set_priorities(&mut self, priorities: &[PiecePriority]) -> Vec<(PeerKey, BlockRef)> {
        let mut cancel = Vec::new();
        for i in 0..self.piece_count {
            let new = priorities
                .get(i as usize)
                .copied()
                .unwrap_or(PiecePriority::Normal);
            self.set_one(i, new, &mut cancel);
        }
        cancel
    }

    fn set_one(&mut self, index: u32, new: PiecePriority, cancel: &mut Vec<(PeerKey, BlockRef)>) {
        let old = self.priority(index);
        if old == new {
            return;
        }
        let size = self.size_of(index);
        let had = self.have.has(index);
        self.bucket_remove(index);
        if old.is_wanted() && size > 0 {
            self.wanted.unset(index);
            if had {
                self.wanted_have -= 1;
            } else {
                self.wanted_left_bytes -= u64::from(size);
            }
        }
        if let Some(p) = self.priority.get_mut(index as usize) {
            *p = new;
        }
        if new.is_wanted() && size > 0 {
            self.wanted.set(index);
            if had {
                self.wanted_have += 1;
            } else {
                self.wanted_left_bytes += u64::from(size);
            }
        }
        if !new.is_wanted() {
            if let Some(part) = self.partial.remove(&index) {
                self.wanted_blocks -= u64::from(part.wanted);
                for (b, state) in part.blocks.iter().enumerate() {
                    if let BlockState::Requested(list) = state
                        && let Some(block) = block_ref(index, part.size, b as u32)
                    {
                        cancel.extend(list.iter().map(|&(k, _)| (k, block)));
                    }
                }
            }
            self.open.remove(&index);
        } else if !had && size > 0 && !self.partial.contains_key(&index) {
            self.bucket_insert(index);
        }
    }

    /// Register a peer's full bitfield, replacing any earlier one. Wrong lengths are ignored.
    pub fn peer_bitfield(&mut self, peer: PeerKey, bf: &Bitfield) {
        if bf.len() != self.piece_count {
            return;
        }
        if let Some(old) = self.peers.remove(&peer) {
            for i in old.iter_set() {
                self.change_avail(i, false);
            }
        }
        for i in bf.iter_set() {
            self.change_avail(i, true);
        }
        self.peers.insert(peer, bf.clone());
    }

    /// A peer announced one more piece.
    pub fn peer_have(&mut self, peer: PeerKey, index: u32) {
        if index >= self.piece_count {
            return;
        }
        let count = self.piece_count;
        let bf = self
            .peers
            .entry(peer)
            .or_insert_with(|| Bitfield::new(count));
        if bf.has(index) {
            return;
        }
        bf.set(index);
        self.change_avail(index, true);
    }

    /// A peer disconnected: forget its pieces and release its requests, which are returned.
    pub fn peer_gone(&mut self, peer: PeerKey) -> Vec<BlockRef> {
        if let Some(old) = self.peers.remove(&peer) {
            for i in old.iter_set() {
                self.change_avail(i, false);
            }
        }
        self.release(|k, _| k == peer)
            .into_iter()
            .map(|(_, b)| b)
            .collect()
    }

    /// Requests older than [`REQUEST_TIMEOUT`] at `now_ms`, released so others can take them.
    pub fn timed_out(&mut self, now_ms: u64) -> Vec<(PeerKey, BlockRef)> {
        let timeout = u64::try_from(REQUEST_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
        self.release(|_, at| now_ms.saturating_sub(at) >= timeout)
    }

    fn release(&mut self, drop: impl Fn(PeerKey, u64) -> bool) -> Vec<(PeerKey, BlockRef)> {
        let mut out = Vec::new();
        for (&index, part) in self.partial.iter_mut() {
            let size = part.size;
            for (b, state) in part.blocks.iter_mut().enumerate() {
                let BlockState::Requested(list) = state else {
                    continue;
                };
                let Some(block) = block_ref(index, size, b as u32) else {
                    continue;
                };
                list.retain(|&(k, at)| {
                    let gone = drop(k, at);
                    if gone {
                        out.push((k, block));
                    }
                    !gone
                });
                if list.is_empty() {
                    *state = BlockState::Wanted;
                    part.wanted += 1;
                    self.wanted_blocks += 1;
                }
            }
            if part.wanted > 0 {
                self.open.insert(index);
            }
        }
        out
    }

    fn sync_open(&mut self, index: u32) {
        if self.partial.get(&index).is_some_and(|p| p.wanted > 0) {
            self.open.insert(index);
        } else {
            self.open.remove(&index);
        }
    }

    /// Choose up to `max` blocks to request from `peer`, which has `peer_has`.
    ///
    /// Order: wanted blocks of partial High pieces, then of partial Normal pieces, then new
    /// High pieces, then new Normal pieces (random for the first [`RANDOM_FIRST`] pieces,
    /// rarest first after that), then in endgame blocks already requested from other peers,
    /// those with the fewest requesters first. Skip pieces are never picked.
    pub fn pick(
        &mut self,
        peer: PeerKey,
        peer_has: &Bitfield,
        max: usize,
        now_ms: u64,
        random: u64,
    ) -> Vec<BlockRef> {
        let mut out = Vec::new();
        if max == 0 {
            return out;
        }
        let mut open: Vec<u32> = self
            .open
            .iter()
            .copied()
            .filter(|&i| peer_has.has(i))
            .collect();
        // stable: High first, index order within a level
        open.sort_by_key(|&i| std::cmp::Reverse(self.priority(i)));
        for index in open {
            if out.len() >= max {
                break;
            }
            if let Some(part) = self.partial.get_mut(&index) {
                self.wanted_blocks -= take_wanted(index, part, peer, now_ms, max, &mut out);
            }
            self.sync_open(index);
        }
        if out.len() < max && self.fresh > 0 {
            let need = max - out.len();
            for index in self.choose_fresh(peer_has, need, random) {
                self.bucket_remove(index);
                let mut part = Partial::new(self.size_of(index));
                self.wanted_blocks += u64::from(part.wanted);
                self.wanted_blocks -= take_wanted(index, &mut part, peer, now_ms, max, &mut out);
                self.partial.insert(index, part);
                self.sync_open(index);
            }
        }
        if out.len() < max && self.in_endgame() {
            let mut cands: Vec<(usize, u32, u32)> = Vec::new();
            for (&index, part) in &self.partial {
                if !peer_has.has(index) {
                    continue;
                }
                for (b, state) in part.blocks.iter().enumerate() {
                    if let BlockState::Requested(list) = state
                        && !list.iter().any(|&(k, _)| k == peer)
                    {
                        cands.push((list.len(), index, b as u32));
                    }
                }
            }
            cands.sort_unstable();
            cands.truncate(max - out.len());
            for (_, index, b) in cands {
                let Some(part) = self.partial.get_mut(&index) else {
                    continue;
                };
                if let (Some(BlockState::Requested(list)), Some(block)) = (
                    part.blocks.get_mut(b as usize),
                    block_ref(index, part.size, b),
                ) {
                    list.push((peer, now_ms));
                    out.push(block);
                }
            }
        }
        out
    }

    /// Fresh pieces the peer has, High level first, enough to cover `need` blocks.
    fn choose_fresh(&self, peer_has: &Bitfield, need: usize, random: u64) -> Vec<u32> {
        let mut chosen = Vec::new();
        let mut blocks = 0usize;
        let mut take = |i: u32, level: usize, chosen: &mut Vec<u32>| {
            if self.pos.get(i as usize).is_some_and(|&p| p != NOT_FRESH)
                && self.priority(i).level() == Some(level)
                && peer_has.has(i)
            {
                chosen.push(i);
                blocks += blocks_in_piece(self.size_of(i)) as usize;
            }
            blocks >= need
        };
        let random_phase = self.have.count() < RANDOM_FIRST && self.piece_count > 0;
        'outer: for level in [1usize, 0] {
            if random_phase {
                let start = (random % u64::from(self.piece_count)) as u32;
                for i in (start..self.piece_count).chain(0..start) {
                    if take(i, level, &mut chosen) {
                        break 'outer;
                    }
                }
            } else {
                for bucket in self.buckets.get(level).into_iter().flatten() {
                    for &i in bucket {
                        if take(i, level, &mut chosen) {
                            break 'outer;
                        }
                    }
                }
            }
        }
        chosen
    }

    /// Record a received block. See [`Received`].
    pub fn block_received(&mut self, peer: PeerKey, block: BlockRef) -> Received {
        let mut r = Received::default();
        let Some(part) = self.partial.get_mut(&block.index) else {
            r.duplicate = true;
            return r;
        };
        let b = block.begin / BLOCK_SIZE;
        let valid = block_ref(block.index, part.size, b).is_some_and(|e| e == block);
        let state = part.blocks.get_mut(b as usize);
        let Some(state) = state.filter(|_| valid) else {
            r.duplicate = true;
            return r;
        };
        match std::mem::replace(state, BlockState::Received) {
            BlockState::Received => {
                r.duplicate = true;
                return r;
            }
            BlockState::Wanted => {
                part.wanted -= 1;
                self.wanted_blocks -= 1;
                if part.wanted == 0 {
                    self.open.remove(&block.index);
                }
            }
            BlockState::Requested(list) => {
                r.cancel_at = list
                    .into_iter()
                    .filter(|&(k, _)| k != peer)
                    .map(|(k, _)| (k, block))
                    .collect();
            }
        }
        part.received += 1;
        if !part.outstanding() {
            r.piece_complete = Some(block.index);
        }
        r
    }

    /// A piece passed its hash check (or was found on disk).
    pub fn piece_verified(&mut self, index: u32) {
        if index >= self.piece_count {
            return;
        }
        if let Some(part) = self.partial.remove(&index) {
            self.wanted_blocks -= u64::from(part.wanted);
        }
        self.open.remove(&index);
        self.bucket_remove(index);
        if !self.have.has(index) {
            self.have.set(index);
            if self.wanted.has(index) {
                self.wanted_have += 1;
                self.wanted_left_bytes -= u64::from(self.size_of(index));
            }
        }
    }

    /// A piece failed its hash check: all of its blocks are wanted again.
    pub fn piece_failed(&mut self, index: u32) {
        if index >= self.piece_count {
            return;
        }
        if let Some(part) = self.partial.remove(&index) {
            self.wanted_blocks -= u64::from(part.wanted);
        }
        self.open.remove(&index);
        if self.have.has(index) {
            self.have.unset(index);
            if self.wanted.has(index) {
                self.wanted_have -= 1;
                self.wanted_left_bytes += u64::from(self.size_of(index));
            }
        }
        if self.pos.get(index as usize) == Some(&NOT_FRESH) && self.wanted.has(index) {
            self.bucket_insert(index);
        }
    }

    /// Verified pieces.
    pub fn have(&self) -> &Bitfield {
        &self.have
    }

    /// True when every wanted (not Skip) piece is verified.
    pub fn is_complete(&self) -> bool {
        self.wanted_have == self.wanted.count()
    }

    /// Number of wanted (not Skip) pieces.
    pub fn wanted_count(&self) -> u32 {
        self.wanted.count()
    }

    /// Number of wanted pieces already verified.
    pub fn wanted_have_count(&self) -> u32 {
        self.wanted_have
    }

    /// Bytes of wanted pieces not yet verified: the tracker `left` value.
    pub fn wanted_remaining_bytes(&self) -> u64 {
        self.wanted_left_bytes
    }

    /// True when every missing wanted block is requested or received, so blocks may be
    /// requested twice.
    pub fn in_endgame(&self) -> bool {
        !self.is_complete()
            && self.fresh == 0
            && self.wanted_blocks == 0
            && self.partial.values().any(Partial::outstanding)
    }

    /// Number of connected peers known to have piece `index`.
    pub fn availability(&self, index: u32) -> u32 {
        self.avail(index)
    }

    /// True if the peer has a wanted piece we do not, so we should be interested.
    pub fn interesting(&self, peer_has: &Bitfield) -> bool {
        peer_has
            .as_bytes()
            .iter()
            .zip(self.have.as_bytes())
            .zip(self.wanted.as_bytes())
            .any(|((p, h), w)| p & !h & w != 0)
    }
}

/// Move up to `max - out.len()` wanted blocks of a piece to requested; returns how many.
fn take_wanted(
    index: u32,
    part: &mut Partial,
    peer: PeerKey,
    now_ms: u64,
    max: usize,
    out: &mut Vec<BlockRef>,
) -> u64 {
    let mut taken = 0u64;
    let size = part.size;
    for (b, state) in part.blocks.iter_mut().enumerate() {
        if out.len() >= max {
            break;
        }
        if matches!(state, BlockState::Wanted)
            && let Some(block) = block_ref(index, size, b as u32)
        {
            *state = BlockState::Requested(vec![(peer, now_ms)]);
            out.push(block);
            taken += 1;
        }
    }
    part.wanted -= taken as u32;
    taken
}

#[cfg(test)]
mod tests {
    use super::*;

    const B: u32 = BLOCK_SIZE;

    #[test]
    fn bitfield_from_bytes_table() {
        let cases: &[(&[u8], u32, Result<u32, PiecesError>)] = &[
            (&[], 0, Ok(0)),
            (&[0b1010_0000], 3, Ok(2)),
            (&[0b1110_0000], 3, Ok(3)),
            (&[0b1111_0000], 3, Err(PiecesError::SpareBitsSet)),
            (&[0b0000_0001], 7, Err(PiecesError::SpareBitsSet)),
            (&[0xFF], 8, Ok(8)),
            (&[0xFF, 0x80], 9, Ok(9)),
            (&[0xFF, 0x40], 9, Err(PiecesError::SpareBitsSet)),
            (
                &[0xFF],
                9,
                Err(PiecesError::WrongLength {
                    expected: 2,
                    got: 1,
                }),
            ),
            (
                &[0, 0],
                8,
                Err(PiecesError::WrongLength {
                    expected: 1,
                    got: 2,
                }),
            ),
        ];
        for (bytes, len, want) in cases {
            let got = Bitfield::from_bytes(bytes, *len).map(|b| b.count());
            assert_eq!(&got, want, "{bytes:?} len {len}");
        }
    }

    #[test]
    fn bitfield_ops() {
        let mut bf = Bitfield::new(10);
        assert_eq!(bf.as_bytes(), &[0, 0]);
        bf.set(0);
        bf.set(9);
        bf.set(9);
        bf.set(10);
        assert_eq!(bf.as_bytes(), &[0x80, 0x40]);
        assert_eq!(bf.count(), 2);
        assert_eq!(bf.iter_set().collect::<Vec<_>>(), vec![0, 9]);
        bf.unset(0);
        bf.unset(0);
        assert_eq!(bf.count(), 1);
        assert!(!bf.has(100));
        let full = Bitfield::full(10);
        assert_eq!(full.as_bytes(), &[0xFF, 0xC0]);
        assert!(full.is_complete());
        assert_eq!(Bitfield::from_bytes(full.as_bytes(), 10).unwrap(), full);
        assert!(full.has_any_missing_from(&bf));
        assert!(!bf.has_any_missing_from(&full));
    }

    #[test]
    fn bitfield_random_bytes_never_panic_and_round_trip() {
        let mut rng = crate::testkit::Rng::new(42);
        for _ in 0..2000 {
            let len = rng.below(100) as u32;
            let n = rng.below(15) as usize;
            let bytes = rng.bytes(n);
            if let Ok(bf) = Bitfield::from_bytes(&bytes, len) {
                assert_eq!(bf.as_bytes(), &bytes[..]);
                assert_eq!(bf.iter_set().count() as u32, bf.count());
            }
        }
    }

    #[test]
    fn size_helpers_table() {
        // (total, piece_length, index, size)
        let cases: &[(u64, u32, u32, Option<u32>)] = &[
            (100, 40, 0, Some(40)),
            (100, 40, 2, Some(20)),
            (100, 40, 3, None),
            (80, 40, 1, Some(40)),
            (80, 40, 2, None),
            (0, 40, 0, None),
            (100, 0, 0, None),
            (u64::MAX, 1 << 20, u32::MAX, Some(1 << 20)),
        ];
        for (total, pl, i, want) in cases {
            assert_eq!(piece_size(*total, *pl, *i), *want, "{total} {pl} {i}");
        }
        assert_eq!(piece_count(100, 40), 3);
        assert_eq!(piece_count(80, 40), 2);
        assert_eq!(blocks_in_piece(B), 1);
        assert_eq!(blocks_in_piece(B + 1), 2);
        assert_eq!(blocks_in_piece(0), 0);
        assert_eq!(
            block_ref(3, B + 5, 1),
            Some(BlockRef {
                index: 3,
                begin: B,
                length: 5
            })
        );
        assert_eq!(block_ref(3, B, 1), None);
        assert_eq!(block_ref(3, B, u32::MAX), None);
    }
}
