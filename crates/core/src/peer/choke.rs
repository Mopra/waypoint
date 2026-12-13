//! Pure: choking and optimistic unchoke decisions, with time and randomness passed in.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

use std::collections::BTreeMap;

use crate::limits::OPTIMISTIC_INTERVAL;
use crate::pieces::PeerKey;

/// Regular unchoke slots, filled by rate.
pub const REGULAR_SLOTS: usize = 4;
/// Weight of a new peer in the optimistic draw, against 1 for others.
pub const NEW_PEER_WEIGHT: u64 = 3;

/// A peer counts as new for the optimistic draw this long after it was first seen.
fn new_peer_window_ms() -> u64 {
    duration_ms(OPTIMISTIC_INTERVAL).saturating_mul(2)
}

fn duration_ms(d: std::time::Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// What the choker needs to know about one connected peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChokePeer {
    /// The peer's key.
    pub key: PeerKey,
    /// The peer is interested in our pieces.
    pub interested: bool,
    /// Bytes per second we receive from the peer.
    pub download_rate: u64,
    /// Bytes per second we send to the peer.
    pub upload_rate: u64,
    /// The peer has unchoked us but sent nothing for a while.
    pub snubbed: bool,
}

/// The choking algorithm: 4 regular slots by rate plus one rotating optimistic slot.
#[derive(Debug, Clone, Default)]
pub struct Choker {
    optimistic: Option<PeerKey>,
    optimistic_since_ms: u64,
    /// First time each connected peer was seen, for the new peer weight.
    first_seen: BTreeMap<PeerKey, u64>,
}

impl Choker {
    /// A choker with no history.
    pub fn new() -> Self {
        Self::default()
    }

    /// The current optimistic unchoke, if any.
    pub fn optimistic(&self) -> Option<PeerKey> {
        self.optimistic
    }

    /// Decide who is unchoked now. Returns the keys to unchoke, sorted; everyone else is choked.
    ///
    /// Regular slots go to the interested peers with the best rate (download rate from them
    /// while leeching, upload rate to them while seeding); snubbed peers are left out of them
    /// while leeching. The optimistic slot goes to an interested peer outside the regular set,
    /// drawn with `random`, new peers weighted 3 to 1, and is redrawn every
    /// [`OPTIMISTIC_INTERVAL`] or when its holder leaves, loses interest or earns a regular slot.
    pub fn tick(
        &mut self,
        now_ms: u64,
        peers: &[ChokePeer],
        seeding: bool,
        random: u64,
    ) -> Vec<PeerKey> {
        self.first_seen
            .retain(|k, _| peers.iter().any(|p| p.key == *k));
        for p in peers {
            self.first_seen.entry(p.key).or_insert(now_ms);
        }

        let rate = |p: &ChokePeer| {
            if seeding {
                p.upload_rate
            } else {
                p.download_rate
            }
        };
        let mut regular: Vec<&ChokePeer> = peers
            .iter()
            .filter(|p| p.interested && (seeding || !p.snubbed))
            .collect();
        regular.sort_by(|a, b| rate(b).cmp(&rate(a)).then(a.key.cmp(&b.key)));
        regular.truncate(REGULAR_SLOTS);
        let mut unchoke: Vec<PeerKey> = regular.iter().map(|p| p.key).collect();

        let candidates: Vec<PeerKey> = peers
            .iter()
            .filter(|p| p.interested && !unchoke.contains(&p.key))
            .map(|p| p.key)
            .collect();

        let expired =
            now_ms.saturating_sub(self.optimistic_since_ms) >= duration_ms(OPTIMISTIC_INTERVAL);
        let keep = match self.optimistic {
            Some(k) => !expired && candidates.contains(&k),
            None => false,
        };
        if !keep {
            let previous = self.optimistic;
            // Rotate away from the previous holder when anyone else can take the slot.
            let pool: Vec<PeerKey> = if candidates.len() > 1 {
                candidates
                    .iter()
                    .copied()
                    .filter(|k| Some(*k) != previous)
                    .collect()
            } else {
                candidates.clone()
            };
            self.optimistic = self.draw(&pool, now_ms, random);
            self.optimistic_since_ms = now_ms;
        }
        if let Some(k) = self.optimistic {
            unchoke.push(k);
        }
        unchoke.sort_unstable();
        unchoke
    }

    fn draw(&self, pool: &[PeerKey], now_ms: u64, random: u64) -> Option<PeerKey> {
        let weight = |k: &PeerKey| {
            let seen = self.first_seen.get(k).copied().unwrap_or(now_ms);
            if now_ms.saturating_sub(seen) < new_peer_window_ms() {
                NEW_PEER_WEIGHT
            } else {
                1
            }
        };
        let total: u64 = pool.iter().map(weight).sum();
        if total == 0 {
            return None;
        }
        let mut r = random % total;
        for k in pool {
            let w = weight(k);
            if r < w {
                return Some(*k);
            }
            r -= w;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROT: u64 = 30_000;

    fn p(key: PeerKey, interested: bool, down: u64, up: u64) -> ChokePeer {
        ChokePeer {
            key,
            interested,
            download_rate: down,
            upload_rate: up,
            snubbed: false,
        }
    }

    fn regular(unchoked: &[PeerKey], c: &Choker) -> Vec<PeerKey> {
        unchoked
            .iter()
            .copied()
            .filter(|k| Some(*k) != c.optimistic())
            .collect()
    }

    #[test]
    fn table() {
        struct Case {
            name: &'static str,
            peers: Vec<ChokePeer>,
            seeding: bool,
            regular: Vec<PeerKey>,
            optimistic_from: Vec<PeerKey>,
        }
        let mut snubbed = p(1, true, 9000, 0);
        snubbed.snubbed = true;
        let cases = vec![
            Case {
                name: "leeching picks best download rates",
                peers: (1..=8).map(|k| p(k, true, k * 100, 1000 - k)).collect(),
                seeding: false,
                regular: vec![5, 6, 7, 8],
                optimistic_from: vec![1, 2, 3, 4],
            },
            Case {
                name: "seeding picks best upload rates",
                peers: (1..=8).map(|k| p(k, true, k * 100, 1000 - k)).collect(),
                seeding: true,
                regular: vec![1, 2, 3, 4],
                optimistic_from: vec![5, 6, 7, 8],
            },
            Case {
                name: "uninterested peers never unchoked",
                peers: vec![p(1, false, 9000, 9000), p(2, true, 1, 1), p(3, false, 5, 5)],
                seeding: false,
                regular: vec![2],
                optimistic_from: vec![],
            },
            Case {
                name: "snubbed excluded from regular while leeching",
                peers: vec![snubbed, p(2, true, 10, 0), p(3, true, 20, 0)],
                seeding: false,
                regular: vec![2, 3],
                optimistic_from: vec![1],
            },
            Case {
                name: "snubbed counts while seeding",
                peers: vec![snubbed, p(2, true, 10, 0), p(3, true, 20, 0)],
                seeding: true,
                regular: vec![1, 2, 3],
                optimistic_from: vec![],
            },
            Case {
                name: "rate ties broken by key",
                peers: (1..=6).map(|k| p(k, true, 50, 50)).collect(),
                seeding: false,
                regular: vec![1, 2, 3, 4],
                optimistic_from: vec![5, 6],
            },
            Case {
                name: "no peers",
                peers: vec![],
                seeding: false,
                regular: vec![],
                optimistic_from: vec![],
            },
        ];
        for case in cases {
            for random in [0u64, 1, 7, u64::MAX] {
                let mut c = Choker::new();
                let out = c.tick(0, &case.peers, case.seeding, random);
                let mut reg = regular(&out, &c);
                reg.sort_unstable();
                assert_eq!(reg, case.regular, "{}", case.name);
                match c.optimistic() {
                    Some(o) => assert!(case.optimistic_from.contains(&o), "{}", case.name),
                    None => assert!(case.optimistic_from.is_empty(), "{}", case.name),
                }
                // deterministic
                let mut c2 = Choker::new();
                assert_eq!(c2.tick(0, &case.peers, case.seeding, random), out);
            }
        }
    }

    #[test]
    fn optimistic_rotates_every_interval() {
        let peers: Vec<ChokePeer> = (1..=10).map(|k| p(k, true, k * 100, 0)).collect();
        let mut c = Choker::new();
        c.tick(0, &peers, false, 3);
        let first = c.optimistic().unwrap();
        // re-evaluated every 10 s, kept until 30 s pass, whatever the randomness
        for t in [10_000, 20_000, 29_999] {
            c.tick(t, &peers, false, t * 31);
            assert_eq!(c.optimistic(), Some(first));
        }
        c.tick(ROT, &peers, false, 3);
        let second = c.optimistic().unwrap();
        assert_ne!(second, first);
        assert!(second <= 6);
        // over many rotations every choked interested peer gets a turn
        let mut seen = std::collections::BTreeSet::new();
        let mut rng = crate::testkit::Rng::new(11);
        for i in 2..200 {
            c.tick(i * ROT, &peers, false, rng.next_u64());
            seen.insert(c.optimistic().unwrap());
        }
        assert_eq!(seen.into_iter().collect::<Vec<_>>(), vec![1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn optimistic_redrawn_when_holder_leaves_or_loses_interest() {
        let mut peers: Vec<ChokePeer> = (1..=6).map(|k| p(k, true, k * 100, 0)).collect();
        let mut c = Choker::new();
        c.tick(0, &peers, false, 0);
        let o = c.optimistic().unwrap();
        peers.iter_mut().find(|x| x.key == o).unwrap().interested = false;
        let out = c.tick(10_000, &peers, false, 0);
        assert!(!out.contains(&o));
        assert!(c.optimistic().is_some());
        let o2 = c.optimistic().unwrap();
        peers.retain(|x| x.key != o2);
        let out = c.tick(20_000, &peers, false, 0);
        assert!(!out.contains(&o2));
    }

    #[test]
    fn optimistic_promoted_to_regular_frees_slot() {
        let mut peers: Vec<ChokePeer> = (1..=6).map(|k| p(k, true, k * 100, 0)).collect();
        let mut c = Choker::new();
        c.tick(0, &peers, false, 0);
        let o = c.optimistic().unwrap();
        peers.iter_mut().find(|x| x.key == o).unwrap().download_rate = 1_000_000;
        let out = c.tick(10_000, &peers, false, 0);
        assert_eq!(out.len(), 5);
        assert_ne!(c.optimistic(), Some(o));
        assert!(out.contains(&o));
    }

    #[test]
    fn new_peers_weighted_three_to_one() {
        // peers 1 and 2 are old; 3 joins late. Regular slots taken by 10..=13.
        let old: Vec<ChokePeer> = [1, 2, 10, 11, 12, 13]
            .iter()
            .map(|&k| p(k, true, if k >= 10 { 1000 } else { 1 }, 0))
            .collect();
        let mut wins = [0u32; 4];
        let mut rng = crate::testkit::Rng::new(5);
        for _ in 0..3000 {
            let mut c = Choker::new();
            c.tick(0, &old, false, 0);
            let mut peers = old.clone();
            peers.push(p(3, true, 1, 0));
            // old peers are past the new window, peer 3 just arrived
            let t = 10 * ROT;
            c.tick(t - 1, &peers, false, 0);
            c.optimistic = None;
            c.tick(t, &peers, false, rng.next_u64());
            wins[usize::try_from(c.optimistic().unwrap()).unwrap()] += 1;
        }
        // expected 600, 600, 1800
        assert!((500..=700).contains(&wins[1]), "{wins:?}");
        assert!((500..=700).contains(&wins[2]), "{wins:?}");
        assert!((1650..=1950).contains(&wins[3]), "{wins:?}");
    }
}
