//! Picker behaviour: rarest first, partial first, short last piece, timeouts, peer loss,
//! failed pieces, endgame, and a randomised swarm simulation.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use waypoint_core::limits::BLOCK_SIZE;
use waypoint_core::peer::BlockRef;
use waypoint_core::pieces::{Bitfield, PeerKey, Picker, RANDOM_FIRST, piece_count, piece_size};
use waypoint_core::testkit::Rng;

const B: u32 = BLOCK_SIZE;

fn bf(len: u32, set: impl IntoIterator<Item = u32>) -> Bitfield {
    let mut b = Bitfield::new(len);
    for i in set {
        b.set(i);
    }
    b
}

/// 10 pieces of 2 blocks, with the first RANDOM_FIRST already verified so rarest first applies.
fn past_random_phase() -> Picker {
    let have = bf(10, 0..RANDOM_FIRST);
    Picker::new(10, 2 * B, 20 * u64::from(B), &have)
}

fn pieces_of(blocks: &[BlockRef]) -> BTreeSet<u32> {
    blocks.iter().map(|b| b.index).collect()
}

#[test]
fn rarest_first() {
    let mut p = past_random_phase();
    let full = Bitfield::full(10);
    p.peer_bitfield(1, &full);
    p.peer_bitfield(2, &bf(10, (0..10).filter(|&i| i != 7)));
    p.peer_bitfield(3, &bf(10, (0..10).filter(|&i| i != 7 && i != 8)));
    assert_eq!(p.availability(7), 1);
    assert_eq!(p.availability(8), 2);
    assert_eq!(p.availability(5), 3);

    let got = p.pick(1, &full, 2, 0, 0);
    assert_eq!(pieces_of(&got), BTreeSet::from([7]));
    assert_eq!(got.len(), 2);
    let got = p.pick(1, &full, 2, 0, 0);
    assert_eq!(pieces_of(&got), BTreeSet::from([8]));

    // availability follows have messages and departures
    p.peer_have(3, 9);
    p.peer_have(3, 9);
    assert_eq!(p.availability(9), 3);
    p.peer_gone(3);
    assert_eq!(p.availability(9), 2);
    assert_eq!(p.availability(5), 2);
    // a peer that lacks the rarest piece gets the next rarest it has
    p.peer_bitfield(4, &bf(10, [4, 5]));
    p.peer_bitfield(5, &bf(10, [4]));
    let got = p.pick(4, &bf(10, [4, 5]), 2, 0, 0);
    assert_eq!(pieces_of(&got), BTreeSet::from([5]));
}

#[test]
fn partial_pieces_first() {
    let mut p = past_random_phase();
    let full = Bitfield::full(10);
    p.peer_bitfield(1, &full);
    p.peer_bitfield(2, &full);
    p.peer_bitfield(3, &bf(10, 0..9));
    // peer 1 starts the rarest piece (9) with one block
    let got = p.pick(1, &full, 1, 0, 0);
    assert_eq!(
        got,
        vec![BlockRef {
            index: 9,
            begin: 0,
            length: B
        }]
    );
    // piece 9 is still rarest, but even if a rarer piece appears the partial one comes first
    p.peer_gone(3);
    p.peer_bitfield(4, &bf(10, (4..10).filter(|&i| i != 6)));
    let got = p.pick(2, &full, 2, 0, 0);
    assert_eq!(
        got[0],
        BlockRef {
            index: 9,
            begin: B,
            length: B
        }
    );
    assert_eq!(got[1].index, 6, "then the rarest new piece");
}

#[test]
fn short_last_piece_and_block() {
    // 3 pieces of 2 blocks, the last piece one full block plus 100 bytes
    let total = 5 * u64::from(B) + 100;
    let n = piece_count(total, 2 * B);
    assert_eq!(n, 3);
    assert_eq!(piece_size(total, 2 * B, 2), Some(B + 100));
    let mut p = Picker::new(n, 2 * B, total, &Bitfield::new(n));
    let full = Bitfield::full(n);
    p.peer_bitfield(1, &full);
    let got: BTreeSet<BlockRef> = p.pick(1, &full, 100, 0, 5).into_iter().collect();
    let want: BTreeSet<BlockRef> = [
        (0, 0, B),
        (0, B, B),
        (1, 0, B),
        (1, B, B),
        (2, 0, B),
        (2, B, 100),
    ]
    .into_iter()
    .map(|(index, begin, length)| BlockRef {
        index,
        begin,
        length,
    })
    .collect();
    assert_eq!(got, want);
    // a wrong length for the short block is not accepted
    let r = p.block_received(
        1,
        BlockRef {
            index: 2,
            begin: B,
            length: B,
        },
    );
    assert!(r.duplicate);
    let r = p.block_received(
        1,
        BlockRef {
            index: 2,
            begin: B,
            length: 100,
        },
    );
    assert!(!r.duplicate);
    let r = p.block_received(
        1,
        BlockRef {
            index: 2,
            begin: 0,
            length: B,
        },
    );
    assert_eq!(r.piece_complete, Some(2));
    p.piece_verified(2);
    assert!(p.have().has(2));
}

#[test]
fn first_pieces_random() {
    let n = 1000;
    let full = Bitfield::full(n);
    let mut firsts = BTreeSet::new();
    let mut rng = Rng::new(3);
    for _ in 0..20 {
        let mut p = Picker::new(n, B, u64::from(n) * u64::from(B), &Bitfield::new(n));
        p.peer_bitfield(1, &full);
        let got = p.pick(1, &full, 1, 0, rng.next_u64());
        firsts.insert(got[0].index);
    }
    assert!(firsts.len() > 15, "first pieces not random: {firsts:?}");
    // once RANDOM_FIRST pieces are verified, rarest first is deterministic
    let mut p = Picker::new(n, B, u64::from(n) * u64::from(B), &bf(n, 0..RANDOM_FIRST));
    p.peer_bitfield(1, &full);
    p.peer_bitfield(2, &bf(n, (0..n).filter(|&i| i != 700)));
    for r in [1, 99, 12345] {
        let mut q = p.clone();
        assert_eq!(q.pick(1, &full, 1, 0, r)[0].index, 700);
    }
}

#[test]
fn timeouts_release_requests() {
    let mut p = past_random_phase();
    let full = Bitfield::full(10);
    p.peer_bitfield(1, &full);
    p.peer_bitfield(2, &full);
    let a = p.pick(1, &full, 3, 1000, 0);
    assert_eq!(a.len(), 3);
    let b = p.pick(2, &full, 3, 5000, 0);
    assert!(p.timed_out(30_999).is_empty());
    let out: BTreeSet<(PeerKey, BlockRef)> = p.timed_out(31_000).into_iter().collect();
    assert_eq!(out, a.iter().map(|&x| (1, x)).collect());
    assert_eq!(p.timed_out(35_000).len(), b.len());
    // released blocks go out again, partial pieces first
    let again = p.pick(2, &full, 6, 40_000, 0);
    let mut expect: Vec<BlockRef> = a.iter().chain(b.iter()).copied().collect();
    expect.sort();
    let mut again_sorted = again.clone();
    again_sorted.sort();
    assert_eq!(again_sorted, expect);
}

#[test]
fn peer_gone_releases_its_blocks() {
    let mut p = past_random_phase();
    let full = Bitfield::full(10);
    p.peer_bitfield(1, &full);
    p.peer_bitfield(2, &full);
    let a = p.pick(1, &full, 3, 0, 0);
    let b = p.pick(2, &full, 3, 0, 0);
    let mut released = p.peer_gone(1);
    released.sort();
    let mut a_sorted = a.clone();
    a_sorted.sort();
    assert_eq!(released, a_sorted);
    assert_eq!(p.availability(5), 1);
    // peer 2 now gets peer 1's old blocks, never its own twice
    let more = p.pick(2, &full, 3, 0, 0);
    for blk in &more {
        assert!(!b.contains(blk));
    }
    assert_eq!(
        more.iter().copied().collect::<BTreeSet<_>>(),
        a.iter().copied().collect()
    );
    assert!(p.peer_gone(99).is_empty());
}

#[test]
fn piece_failed_wants_all_blocks_again() {
    let mut p = past_random_phase();
    let full = Bitfield::full(10);
    p.peer_bitfield(1, &full);
    let got = p.pick(1, &full, 2, 0, 0);
    let index = got[0].index;
    assert_eq!(pieces_of(&got), BTreeSet::from([index]));
    assert_eq!(p.block_received(1, got[0]).piece_complete, None);
    assert!(p.block_received(1, got[0]).duplicate);
    assert_eq!(p.block_received(1, got[1]).piece_complete, Some(index));
    p.piece_failed(index);
    assert!(!p.have().has(index));
    let again = p.pick(1, &bf(10, [index]), 2, 0, 0);
    assert_eq!(again, got);
    p.block_received(1, got[0]);
    p.block_received(1, got[1]);
    p.piece_verified(index);
    assert!(p.have().has(index));
    assert!(p.block_received(1, got[0]).duplicate);
}

#[test]
fn endgame_duplicates_and_cancels() {
    // 2 pieces of 2 blocks, nothing had
    let mut p = Picker::new(2, 2 * B, 4 * u64::from(B), &Bitfield::new(2));
    let full = Bitfield::full(2);
    for k in 1..=3 {
        p.peer_bitfield(k, &full);
    }
    let a = p.pick(1, &full, 3, 0, 0);
    assert_eq!(a.len(), 3);
    assert!(!p.in_endgame());
    let b = p.pick(2, &full, 3, 0, 0);
    // peer 2 gets the last wanted block first, then endgame duplicates of peer 1's
    assert!(!a.contains(&b[0]));
    assert!(p.in_endgame());
    assert_eq!(b.len(), 3);
    assert!(b[1..].iter().all(|x| a.contains(x)));
    // peer 3 gets duplicates of the blocks with fewest requesters first
    let c = p.pick(3, &full, 4, 0, 0);
    assert_eq!(c.len(), 4);
    let blk = |index, begin| BlockRef {
        index,
        begin,
        length: B,
    };
    assert_eq!(c, vec![blk(1, 0), blk(1, B), blk(0, 0), blk(0, B)]);
    // no peer is given the same block twice
    assert!(p.pick(3, &full, 4, 0, 0).is_empty());

    // a block arrives from peer 2: cancel it at peers 1 and 3
    let blk = b[1];
    let r = p.block_received(2, blk);
    let mut cancels = r.cancel_at.clone();
    cancels.sort();
    assert_eq!(cancels, vec![(1, blk), (3, blk)]);
    assert!(!r.duplicate);
    // a late copy from peer 1 is a duplicate
    let r = p.block_received(1, blk);
    assert!(r.duplicate && r.cancel_at.is_empty());
}

#[test]
fn complete_torrent_picks_nothing() {
    let mut p = Picker::new(3, B, 3 * u64::from(B), &Bitfield::full(3));
    assert!(p.is_complete());
    assert!(!p.in_endgame());
    assert!(p.pick(1, &Bitfield::full(3), 10, 0, 0).is_empty());
    assert!(!p.interesting(&Bitfield::full(3)));
}

#[test]
fn large_torrent_is_fast() {
    let n = 100_000u32;
    let mut rng = Rng::new(9);
    let mut p = Picker::new(
        n,
        4 * B,
        u64::from(n) * 4 * u64::from(B),
        &bf(n, 0..RANDOM_FIRST),
    );
    let mut fields = Vec::new();
    for k in 0..50u64 {
        let f = bf(n, (0..n).filter(|_| rng.below(2) == 0));
        p.peer_bitfield(k, &f);
        fields.push(f);
    }
    let start = std::time::Instant::now();
    let mut total = 0;
    for round in 0..200u64 {
        for (k, f) in fields.iter().enumerate() {
            total += p.pick(k as u64, f, 16, round, round).len();
        }
    }
    assert_eq!(total, 200 * 50 * 16);
    assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
}

/// Fake peers download a whole torrent with random delivery order, timeouts, disconnects
/// and hash failures. Outside endgame every block is received exactly once per attempt.
#[test]
fn randomised_swarm_simulation() {
    let mut totals = Stats::default();
    for seed in 1..=40u64 {
        let s = simulate(seed);
        totals.cancels += s.cancels;
        totals.duplicates += s.duplicates;
        totals.timeouts += s.timeouts;
        totals.failures += s.failures;
    }
    // the simulation really exercised the interesting paths
    assert!(totals.cancels > 0, "{totals:?}");
    assert!(totals.duplicates > 0, "{totals:?}");
    assert!(totals.timeouts > 0, "{totals:?}");
    assert!(totals.failures > 0, "{totals:?}");
}

#[derive(Debug, Default)]
struct Stats {
    cancels: u32,
    duplicates: u32,
    timeouts: u32,
    failures: u32,
}

fn simulate(seed: u64) -> Stats {
    let mut stats = Stats::default();
    let mut rng = Rng::new(seed);
    let piece_length = B * (1 + rng.below(4) as u32);
    let total = 1 + rng.below(u64::from(piece_length) * 40);
    let n = piece_count(total, piece_length);
    let mut have = Bitfield::new(n);
    for i in 0..n {
        if rng.below(10) == 0 {
            have.set(i);
        }
    }
    let mut p = Picker::new(n, piece_length, total, &have);

    // peers: key -> bitfield; one seed so the torrent can always finish
    let mut peers: BTreeMap<PeerKey, Bitfield> = BTreeMap::new();
    let mut next_key = 0u64;
    let mut connect =
        |p: &mut Picker, peers: &mut BTreeMap<PeerKey, Bitfield>, rng: &mut Rng, seed: bool| {
            let f = if seed {
                Bitfield::full(n)
            } else {
                bf(n, (0..n).filter(|_| rng.below(3) != 0))
            };
            p.peer_bitfield(next_key, &f);
            peers.insert(next_key, f);
            next_key += 1;
        };
    connect(&mut p, &mut peers, &mut rng, true);
    for _ in 0..4 {
        connect(&mut p, &mut peers, &mut rng, false);
    }

    // (peer, block, live): live is false once cancelled but still in flight
    let mut pending: Vec<(PeerKey, BlockRef, bool)> = Vec::new();
    let mut received: HashMap<BlockRef, u32> = HashMap::new();
    let mut endgame_blocks: BTreeSet<BlockRef> = BTreeSet::new();
    let mut failed_once: BTreeSet<u32> = BTreeSet::new();
    let mut now = 0u64;
    let mut steps = 0;
    while !p.is_complete() {
        steps += 1;
        assert!(steps < 200_000, "seed {seed}: no progress");
        now += rng.below(200);

        // requests up to a pipeline of 4 per peer
        let keys: Vec<PeerKey> = peers.keys().copied().collect();
        for k in keys {
            let inflight = pending.iter().filter(|(pk, _, _)| *pk == k).count();
            if inflight < 4 {
                let endgame_before = p.in_endgame();
                let got = p.pick(k, &peers[&k], 4 - inflight, now, rng.next_u64());
                for blk in got {
                    assert!(
                        peers[&k].has(blk.index),
                        "seed {seed}: picked a piece the peer lacks"
                    );
                    assert!(!p.have().has(blk.index));
                    if p.in_endgame() || endgame_before {
                        endgame_blocks.insert(blk);
                    }
                    assert!(
                        !pending.contains(&(k, blk, true)),
                        "seed {seed}: same block twice to one peer"
                    );
                    pending.push((k, blk, true));
                }
            }
        }

        // random events
        match rng.below(100) {
            0 if peers.len() > 1 => {
                // a non-seed peer leaves, a new one arrives
                let keys: Vec<PeerKey> = peers.keys().copied().skip(1).collect();
                let k = keys[rng.below(keys.len() as u64) as usize];
                let released = p.peer_gone(k);
                let mut mine: Vec<BlockRef> = pending
                    .iter()
                    .filter(|(pk, _, live)| *pk == k && *live)
                    .map(|(_, b, _)| *b)
                    .collect();
                let mut released_sorted = released.clone();
                released_sorted.sort();
                mine.sort();
                assert_eq!(released_sorted, mine, "seed {seed}: peer_gone released");
                pending.retain(|(pk, _, _)| *pk != k);
                peers.remove(&k);
                connect(&mut p, &mut peers, &mut rng, false);
            }
            1 => {
                // a big time jump: some requests time out; the engine cancels them
                now += 31_000;
                for (k, blk) in p.timed_out(now) {
                    let pos = pending.iter().position(|e| *e == (k, blk, true));
                    assert!(
                        pos.is_some(),
                        "seed {seed}: timed out a request not pending"
                    );
                    pending.swap_remove(pos.unwrap());
                    stats.timeouts += 1;
                }
            }
            _ => {}
        }

        // deliver one random pending block
        if pending.is_empty() {
            continue;
        }
        let (k, blk, _) = pending.swap_remove(rng.below(pending.len() as u64) as usize);
        let r = p.block_received(k, blk);
        if r.duplicate {
            assert!(
                endgame_blocks.contains(&blk),
                "seed {seed}: duplicate {blk:?} outside endgame"
            );
            stats.duplicates += 1;
            continue;
        }
        *received.entry(blk).or_default() += 1;
        assert_eq!(received[&blk], 1, "seed {seed}: {blk:?} accepted twice");
        for (ck, cblk) in r.cancel_at {
            assert_eq!(cblk, blk);
            stats.cancels += 1;
            assert!(
                endgame_blocks.contains(&blk),
                "seed {seed}: cancel outside endgame"
            );
            // half the time the cancel arrives in time, otherwise the copy is a duplicate
            if rng.below(2) == 0 {
                if let Some(pos) = pending.iter().position(|e| *e == (ck, cblk, true)) {
                    pending.swap_remove(pos);
                }
            } else if let Some(e) = pending.iter_mut().find(|e| **e == (ck, cblk, true)) {
                e.2 = false;
            }
        }
        if let Some(index) = r.piece_complete {
            if rng.below(8) == 0 && failed_once.insert(index) {
                p.piece_failed(index);
                stats.failures += 1;
                // the engine cancels any endgame copies still in flight
                pending.retain(|(_, b, _)| b.index != index);
                received.retain(|b, _| b.index != index);
                endgame_blocks.retain(|b| b.index != index);
            } else {
                p.piece_verified(index);
            }
        }
    }

    // every block of every missing piece was accepted exactly once
    for i in (0..n).filter(|&i| !have.has(i)) {
        let size = piece_size(total, piece_length, i).unwrap();
        let mut begin = 0;
        while begin < size {
            let length = (size - begin).min(B);
            let blk = BlockRef {
                index: i,
                begin,
                length,
            };
            assert_eq!(received.get(&blk), Some(&1), "seed {seed}: {blk:?}");
            begin += length;
        }
    }
    assert!(!p.in_endgame());
    stats
}
