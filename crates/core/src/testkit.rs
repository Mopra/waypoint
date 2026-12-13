//! Test helpers: seeded xorshift, in memory torrent builder, test seeder.
//!
//! Compiled always (hidden from docs) so integration tests and other crates
//! can use it. Nothing here is used by the client at run time.

use std::collections::BTreeMap;

use bencode::Value;
use sha1::{Digest, Sha1};

use crate::id::InfoHash;

// Random numbers

/// Deterministic xorshift64* generator for tests. Not for cryptography.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    /// Creates a generator from a seed. A zero seed is replaced by a fixed constant.
    pub fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    /// Next 64 random bits.
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Uniform value in `0..n`. Returns 0 when `n` is 0.
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            return 0;
        }
        // Rejection sampling to avoid modulo bias.
        let zone = u64::MAX - (u64::MAX % n);
        loop {
            let v = self.next_u64();
            if v < zone {
                return v % n;
            }
        }
    }

    /// Fills `buf` with random bytes.
    pub fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }

    /// Returns `len` random bytes.
    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut v = vec![0u8; len];
        self.fill(&mut v);
        v
    }
}

// Torrent builder

/// Default piece length for built torrents: 16 KiB.
pub const DEFAULT_PIECE_LENGTH: u32 = 16 * 1024;

/// Builds a valid BEP 3 .torrent in memory from file contents.
///
/// One file with an empty path (or [`TorrentBuilder::single`]) gives a single
/// file torrent (`length`); anything else gives a multi file torrent (`files`).
#[derive(Debug, Clone)]
pub struct TorrentBuilder {
    name: String,
    piece_length: u32,
    files: Vec<(Vec<String>, Vec<u8>)>,
    announce: Option<String>,
    announce_list: Vec<Vec<String>>,
    private: bool,
    comment: Option<String>,
}

/// The output of [`TorrentBuilder::build`].
#[derive(Debug, Clone)]
pub struct BuiltTorrent {
    /// The whole bencoded .torrent file.
    pub torrent_bytes: Vec<u8>,
    /// The bencoded `info` dictionary, exactly as it appears in `torrent_bytes`.
    pub info_bytes: Vec<u8>,
    /// SHA-1 of `info_bytes`.
    pub info_hash: InfoHash,
    /// Piece length in bytes.
    pub piece_length: u32,
    /// SHA-1 of each piece of `data`.
    pub pieces: Vec<[u8; 20]>,
    /// Files in order. Single file: path is `[name]`. Multi file: the `path`
    /// components, without the torrent name directory.
    pub files: Vec<(Vec<String>, Vec<u8>)>,
    /// All file contents concatenated.
    pub data: Vec<u8>,
}

impl TorrentBuilder {
    /// Starts a torrent named `name` with no files and 16 KiB pieces.
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            piece_length: DEFAULT_PIECE_LENGTH,
            files: Vec::new(),
            announce: None,
            announce_list: Vec::new(),
            private: false,
            comment: None,
        }
    }

    /// Starts a single file torrent named `name` holding `data`.
    pub fn single(name: &str, data: impl Into<Vec<u8>>) -> Self {
        Self::new(name).file(&[], data)
    }

    /// Sets the piece length in bytes. Must be nonzero.
    pub fn piece_length(mut self, n: u32) -> Self {
        self.piece_length = n;
        self
    }

    /// Adds a file. An empty `path` means the single file case.
    pub fn file(mut self, path: &[&str], data: impl Into<Vec<u8>>) -> Self {
        let path = path.iter().map(|s| (*s).to_owned()).collect();
        self.files.push((path, data.into()));
        self
    }

    /// Sets the `announce` URL.
    pub fn announce(mut self, url: &str) -> Self {
        self.announce = Some(url.to_owned());
        self
    }

    /// Appends one tier to `announce-list` (BEP 12).
    pub fn announce_tier(mut self, urls: &[&str]) -> Self {
        self.announce_list
            .push(urls.iter().map(|s| (*s).to_owned()).collect());
        self
    }

    /// Sets the `private` flag (BEP 27). Only written when true.
    pub fn private(mut self, private: bool) -> Self {
        self.private = private;
        self
    }

    /// Sets the top level `comment`.
    pub fn comment(mut self, comment: &str) -> Self {
        self.comment = Some(comment.to_owned());
        self
    }

    /// Encodes the torrent. Panics on misuse (zero piece length, no files,
    /// or an empty path mixed with other files), since this is a test helper.
    pub fn build(self) -> BuiltTorrent {
        assert!(self.piece_length > 0, "piece length must be nonzero");
        assert!(!self.files.is_empty(), "a torrent needs at least one file");
        let single = self.files.len() == 1 && self.files.iter().all(|(p, _)| p.is_empty());
        assert!(
            single || self.files.iter().all(|(p, _)| !p.is_empty()),
            "an empty path is only allowed as the only file"
        );

        let data: Vec<u8> = self
            .files
            .iter()
            .flat_map(|(_, d)| d.iter().copied())
            .collect();
        let pieces: Vec<[u8; 20]> = data
            .chunks(self.piece_length as usize)
            .map(sha1_of)
            .collect();

        let mut info = BTreeMap::new();
        info.insert(b"name".to_vec(), bytes(self.name.as_bytes()));
        info.insert(
            b"piece length".to_vec(),
            Value::Int(i64::from(self.piece_length)),
        );
        info.insert(b"pieces".to_vec(), Value::Bytes(pieces.concat()));
        if self.private {
            info.insert(b"private".to_vec(), Value::Int(1));
        }
        if single {
            info.insert(b"length".to_vec(), Value::Int(len_i64(data.len())));
        } else {
            let entries = self
                .files
                .iter()
                .map(|(path, d)| {
                    let mut f = BTreeMap::new();
                    f.insert(b"length".to_vec(), Value::Int(len_i64(d.len())));
                    f.insert(
                        b"path".to_vec(),
                        Value::List(path.iter().map(|c| bytes(c.as_bytes())).collect()),
                    );
                    Value::Dict(f)
                })
                .collect();
            info.insert(b"files".to_vec(), Value::List(entries));
        }
        let info = Value::Dict(info);
        let info_bytes = bencode::encode(&info);

        let mut root = BTreeMap::new();
        root.insert(b"info".to_vec(), info);
        if let Some(url) = &self.announce {
            root.insert(b"announce".to_vec(), bytes(url.as_bytes()));
        }
        if !self.announce_list.is_empty() {
            let tiers = self
                .announce_list
                .iter()
                .map(|tier| Value::List(tier.iter().map(|u| bytes(u.as_bytes())).collect()))
                .collect();
            root.insert(b"announce-list".to_vec(), Value::List(tiers));
        }
        if let Some(c) = &self.comment {
            root.insert(b"comment".to_vec(), bytes(c.as_bytes()));
        }
        root.insert(b"created by".to_vec(), bytes(b"waypoint testkit"));
        let torrent_bytes = bencode::encode(&Value::Dict(root));

        let files = if single {
            let d = self
                .files
                .into_iter()
                .next()
                .map(|(_, d)| d)
                .unwrap_or_default();
            vec![(vec![self.name], d)]
        } else {
            self.files
        };

        BuiltTorrent {
            torrent_bytes,
            info_hash: InfoHash(sha1_of(&info_bytes)),
            info_bytes,
            piece_length: self.piece_length,
            pieces,
            files,
            data,
        }
    }
}

fn sha1_of(data: &[u8]) -> [u8; 20] {
    Sha1::digest(data).into()
}

fn bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}

fn len_i64(n: usize) -> i64 {
    i64::try_from(n).expect("test data fits in i64")
}

// Fixtures

/// Reads `crates/core/tests/fixtures/<name>`. Panics if it is missing.
pub fn fixture(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("fixture {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rng_is_deterministic() {
        let mut a = Rng::new(42);
        let mut b = Rng::new(42);
        for _ in 0..100 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
        assert_ne!(Rng::new(1).next_u64(), Rng::new(2).next_u64());
    }

    #[test]
    fn below_stays_in_range() {
        let mut r = Rng::new(7);
        for n in 1..200u64 {
            assert!(r.below(n) < n);
        }
        assert_eq!(r.below(0), 0);
    }

    #[test]
    fn zero_seed_is_not_stuck() {
        let mut r = Rng::new(0);
        assert_ne!(r.next_u64(), 0);
        assert_ne!(r.bytes(13), vec![0u8; 13]);
    }
}
