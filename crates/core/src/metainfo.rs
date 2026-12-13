//! Metainfo: parsing .torrent files and computing the info hash.
//!
//! Pure. The info hash is SHA-1 over the raw `info` span of the input, never
//! over a re-encoding, so torrents with odd but valid encodings keep their hash.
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
use std::fmt;

use bencode::Value;
use sha1::{Digest, Sha1};

use crate::id::InfoHash;
use crate::limits;

/// Largest accepted `piece length`.
pub const PIECE_LENGTH_MAX: u32 = 64 * 1024 * 1024;
/// Most trackers kept from `announce-list`, over all tiers.
const TRACKERS_MAX: usize = 256;

/// A parsed .torrent file (or BEP 9 metadata).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metainfo {
    /// SHA-1 of the raw `info` dictionary bytes.
    pub info_hash: InfoHash,
    /// The parsed `info` dictionary.
    pub info: Info,
    /// The raw `info` dictionary bytes, for serving metadata (BEP 9).
    pub info_bytes: Vec<u8>,
    /// Tracker tiers (BEP 12), or one tier holding `announce`. Empty when none.
    pub announce_tiers: Vec<Vec<String>>,
    /// Free text `comment`.
    pub comment: Option<String>,
    /// Free text `created by`.
    pub created_by: Option<String>,
    /// `creation date`, seconds since the Unix epoch.
    pub creation_date: Option<i64>,
}

/// The `info` dictionary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    /// Suggested name: the file name (single file) or root directory (multi file). Not sanitised.
    pub name: String,
    /// Bytes per piece (the last piece may be shorter).
    pub piece_length: u32,
    /// SHA-1 of each piece.
    pub pieces: Vec<[u8; 20]>,
    /// Files in torrent order.
    pub files: Vec<FileEntry>,
    /// Sum of all file lengths.
    pub total_length: u64,
    /// BEP 27 private flag.
    pub private: bool,
    /// True when the torrent used the `files` list.
    pub multi_file: bool,
}

/// One file of a torrent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    /// Path relative to the torrent's root. Single file: `[name]`. Multi file: the
    /// `path` components (the `name` directory is not included). Not sanitised.
    pub path: Vec<String>,
    /// Length in bytes.
    pub length: u64,
}

impl Info {
    /// Number of pieces.
    pub fn piece_count(&self) -> u32 {
        // parse_info guarantees the count fits in u32.
        u32::try_from(self.pieces.len()).unwrap_or(u32::MAX)
    }

    /// Size of piece `index`, or `None` when it is out of range.
    pub fn piece_size(&self, index: u32) -> Option<u32> {
        if index >= self.piece_count() {
            return None;
        }
        let start = u64::from(index).checked_mul(u64::from(self.piece_length))?;
        let left = self.total_length.checked_sub(start)?;
        let size = left.min(u64::from(self.piece_length));
        u32::try_from(size).ok()
    }
}

/// Why a .torrent could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetainfoError {
    /// Input is larger than the cap (bytes given).
    TooLarge(usize),
    /// Not valid bencode.
    Bencode(bencode::Error),
    /// The top level value is not a dictionary.
    NotADict,
    /// A required field is missing.
    MissingField(&'static str),
    /// A field has the wrong bencode type.
    WrongType(&'static str),
    /// A field has a value outside what is allowed.
    InvalidValue(&'static str),
    /// `pieces` length is not a multiple of 20.
    BadPiecesLength(usize),
    /// Number of piece hashes does not match the total length.
    PieceCountMismatch {
        /// Pieces the total length needs.
        expected: u64,
        /// Piece hashes present.
        actual: u64,
    },
    /// A file path is empty.
    EmptyPath,
    /// File lengths overflow.
    LengthOverflow,
    /// A BitTorrent v2 only torrent (BEP 52), which is not supported.
    UnsupportedV2,
}

impl fmt::Display for MetainfoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge(n) => write!(f, "torrent is too large ({n} bytes)"),
            Self::Bencode(e) => write!(f, "invalid bencode: {e}"),
            Self::NotADict => f.write_str("torrent is not a bencode dictionary"),
            Self::MissingField(k) => write!(f, "missing field `{k}`"),
            Self::WrongType(k) => write!(f, "field `{k}` has the wrong type"),
            Self::InvalidValue(what) => write!(f, "invalid value: {what}"),
            Self::BadPiecesLength(n) => {
                write!(f, "`pieces` length {n} is not a multiple of 20")
            }
            Self::PieceCountMismatch { expected, actual } => write!(
                f,
                "torrent has {actual} piece hashes but its size needs {expected}"
            ),
            Self::EmptyPath => f.write_str("a file has an empty path"),
            Self::LengthOverflow => f.write_str("file lengths overflow"),
            Self::UnsupportedV2 => {
                f.write_str("BitTorrent v2 only torrents are not supported (hybrid torrents are)")
            }
        }
    }
}

impl std::error::Error for MetainfoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Bencode(e) => Some(e),
            _ => None,
        }
    }
}

impl From<bencode::Error> for MetainfoError {
    fn from(e: bencode::Error) -> Self {
        Self::Bencode(e)
    }
}

/// SHA-1 of the given bytes as an info hash.
pub fn info_hash_of(info_bytes: &[u8]) -> InfoHash {
    let digest: [u8; 20] = Sha1::digest(info_bytes).into();
    InfoHash(digest)
}

/// Parses a .torrent file.
pub fn parse(bytes: &[u8]) -> Result<Metainfo, MetainfoError> {
    if bytes.len() > limits::TORRENT_FILE_MAX {
        return Err(MetainfoError::TooLarge(bytes.len()));
    }
    let root = bencode::decode(bytes)?;
    let dict = root.as_dict().ok_or(MetainfoError::NotADict)?;
    let info_value = dict
        .get(&b"info"[..])
        .ok_or(MetainfoError::MissingField("info"))?;
    let info_bytes =
        bencode::raw_dict_value(bytes, b"info")?.ok_or(MetainfoError::MissingField("info"))?;
    let info = parse_info(info_value)?;

    Ok(Metainfo {
        info_hash: info_hash_of(info_bytes),
        info,
        info_bytes: info_bytes.to_vec(),
        announce_tiers: announce_tiers(dict),
        comment: text_field(dict, b"comment.utf-8").or_else(|| text_field(dict, b"comment")),
        created_by: text_field(dict, b"created by"),
        creation_date: dict.get(&b"creation date"[..]).and_then(Value::as_int),
    })
}

/// Parses BEP 9 metadata (a bare `info` dictionary). Trackers are empty. The
/// caller has already checked the bytes against the expected info hash.
pub fn from_info_bytes(info_bytes: &[u8]) -> Result<Metainfo, MetainfoError> {
    if info_bytes.len() > limits::METADATA_MAX {
        return Err(MetainfoError::TooLarge(info_bytes.len()));
    }
    let value = bencode::decode(info_bytes)?;
    let info = parse_info(&value)?;
    Ok(Metainfo {
        info_hash: info_hash_of(info_bytes),
        info,
        info_bytes: info_bytes.to_vec(),
        announce_tiers: Vec::new(),
        comment: None,
        created_by: None,
        creation_date: None,
    })
}

type Dict = BTreeMap<Vec<u8>, Value>;

fn parse_info(value: &Value) -> Result<Info, MetainfoError> {
    let info = value.as_dict().ok_or(MetainfoError::WrongType("info"))?;

    // v2 only (BEP 52): `meta version` 2 and no v1 `pieces`. Hybrids carry both.
    let meta_version = info.get(&b"meta version"[..]).and_then(Value::as_int);
    if meta_version == Some(2) && !info.contains_key(&b"pieces"[..]) {
        return Err(MetainfoError::UnsupportedV2);
    }

    let name =
        utf8_preferred(info, b"name.utf-8", "name")?.ok_or(MetainfoError::MissingField("name"))?;
    if name.is_empty() {
        return Err(MetainfoError::InvalidValue("empty name"));
    }

    let piece_length_raw = info
        .get(&b"piece length"[..])
        .ok_or(MetainfoError::MissingField("piece length"))?
        .as_int()
        .ok_or(MetainfoError::WrongType("piece length"))?;
    let piece_length = u32::try_from(piece_length_raw)
        .ok()
        .filter(|&n| n > 0 && n <= PIECE_LENGTH_MAX)
        .ok_or(MetainfoError::InvalidValue(
            "piece length must be 1 byte to 64 MiB",
        ))?;

    let pieces_raw = info
        .get(&b"pieces"[..])
        .ok_or(MetainfoError::MissingField("pieces"))?
        .as_bytes()
        .ok_or(MetainfoError::WrongType("pieces"))?;
    if pieces_raw.len() % 20 != 0 {
        return Err(MetainfoError::BadPiecesLength(pieces_raw.len()));
    }
    let pieces: Vec<[u8; 20]> = pieces_raw
        .chunks_exact(20)
        .filter_map(|c| <[u8; 20]>::try_from(c).ok())
        .collect();

    let (files, multi_file) = match (info.get(&b"files"[..]), info.get(&b"length"[..])) {
        (Some(_), Some(_)) => {
            return Err(MetainfoError::InvalidValue(
                "both `length` and `files` present",
            ));
        }
        (Some(list), None) => (parse_files(list)?, true),
        (None, Some(len)) => {
            let length = file_length(len)?;
            (
                vec![FileEntry {
                    path: vec![name.clone()],
                    length,
                }],
                false,
            )
        }
        (None, None) => return Err(MetainfoError::MissingField("length or files")),
    };

    let total_length = files
        .iter()
        .try_fold(0u64, |acc, f| acc.checked_add(f.length))
        .ok_or(MetainfoError::LengthOverflow)?;
    if total_length == 0 {
        return Err(MetainfoError::InvalidValue("total length is zero"));
    }

    let expected = total_length.div_ceil(u64::from(piece_length));
    let actual = u64::try_from(pieces.len()).map_err(|_| MetainfoError::LengthOverflow)?;
    if expected != actual {
        return Err(MetainfoError::PieceCountMismatch { expected, actual });
    }
    if u32::try_from(expected).is_err() {
        return Err(MetainfoError::InvalidValue("too many pieces"));
    }

    let private = info.get(&b"private"[..]).and_then(Value::as_int) == Some(1);

    Ok(Info {
        name,
        piece_length,
        pieces,
        files,
        total_length,
        private,
        multi_file,
    })
}

fn parse_files(list: &Value) -> Result<Vec<FileEntry>, MetainfoError> {
    let list = list.as_list().ok_or(MetainfoError::WrongType("files"))?;
    if list.is_empty() {
        return Err(MetainfoError::InvalidValue("empty `files` list"));
    }
    list.iter()
        .map(|entry| {
            let entry = entry.as_dict().ok_or(MetainfoError::WrongType("files"))?;
            let length = file_length(
                entry
                    .get(&b"length"[..])
                    .ok_or(MetainfoError::MissingField("files.length"))?,
            )?;
            let path_value = entry
                .get(&b"path.utf-8"[..])
                .filter(|p| is_utf8_path(p))
                .or_else(|| entry.get(&b"path"[..]))
                .ok_or(MetainfoError::MissingField("files.path"))?;
            let path = path_components(path_value)?;
            if path.is_empty() || path.iter().all(String::is_empty) {
                return Err(MetainfoError::EmptyPath);
            }
            Ok(FileEntry { path, length })
        })
        .collect()
}

fn path_components(value: &Value) -> Result<Vec<String>, MetainfoError> {
    value
        .as_list()
        .ok_or(MetainfoError::WrongType("files.path"))?
        .iter()
        .map(|c| {
            c.as_bytes()
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .ok_or(MetainfoError::WrongType("files.path"))
        })
        .collect()
}

fn is_utf8_path(value: &Value) -> bool {
    value.as_list().is_some_and(|l| {
        l.iter()
            .all(|c| c.as_bytes().is_some_and(|b| std::str::from_utf8(b).is_ok()))
    })
}

fn file_length(value: &Value) -> Result<u64, MetainfoError> {
    let n = value.as_int().ok_or(MetainfoError::WrongType("length"))?;
    u64::try_from(n).map_err(|_| MetainfoError::InvalidValue("negative file length"))
}

/// Reads a text field, preferring a valid UTF-8 `preferred` key over `fallback`.
/// Non UTF-8 bytes in the fallback are replaced, not rejected.
fn utf8_preferred(
    dict: &Dict,
    preferred: &[u8],
    fallback: &'static str,
) -> Result<Option<String>, MetainfoError> {
    if let Some(s) = dict.get(preferred).and_then(Value::as_bytes)
        && let Ok(s) = std::str::from_utf8(s)
    {
        return Ok(Some(s.to_owned()));
    }
    match dict.get(fallback.as_bytes()) {
        None => Ok(None),
        Some(v) => v
            .as_bytes()
            .map(|b| Some(String::from_utf8_lossy(b).into_owned()))
            .ok_or(MetainfoError::WrongType(fallback)),
    }
}

fn text_field(dict: &Dict, key: &[u8]) -> Option<String> {
    dict.get(key)
        .and_then(Value::as_bytes)
        .map(|b| String::from_utf8_lossy(b).into_owned())
}

/// BEP 12 tiers from `announce-list`, falling back to `announce`. Entries that are
/// not strings, empty strings and duplicates are dropped; empty tiers are dropped.
fn announce_tiers(dict: &Dict) -> Vec<Vec<String>> {
    let mut seen = std::collections::BTreeSet::new();
    let mut tiers = Vec::new();
    if let Some(list) = dict.get(&b"announce-list"[..]).and_then(Value::as_list) {
        for tier in list.iter().filter_map(Value::as_list) {
            let mut urls = Vec::new();
            for url in tier.iter().filter_map(Value::as_str) {
                let url = url.trim();
                if seen.len() >= TRACKERS_MAX {
                    break;
                }
                if !url.is_empty() && seen.insert(url.to_owned()) {
                    urls.push(url.to_owned());
                }
            }
            if !urls.is_empty() {
                tiers.push(urls);
            }
        }
    }
    if tiers.is_empty()
        && let Some(url) = dict.get(&b"announce"[..]).and_then(Value::as_str)
        && !url.trim().is_empty()
    {
        tiers.push(vec![url.trim().to_owned()]);
    }
    tiers
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::Rng;

    fn s(x: &str) -> Value {
        Value::from(x)
    }

    fn hashes(n: usize) -> Value {
        Value::from(vec![0xaa_u8; n * 20])
    }

    fn single_info(length: i64, piece_length: i64, n_pieces: usize) -> Value {
        Value::dict([
            ("name", s("file.bin")),
            ("length", Value::Int(length)),
            ("piece length", Value::Int(piece_length)),
            ("pieces", hashes(n_pieces)),
        ])
    }

    fn torrent(info: Value) -> Vec<u8> {
        bencode::encode(&Value::dict([
            ("announce", s("http://tracker.example/announce")),
            ("info", info),
        ]))
    }

    fn with(info: &Value, key: &str, v: Option<Value>) -> Value {
        let mut d = info.as_dict().cloned().unwrap_or_default();
        match v {
            Some(v) => d.insert(key.as_bytes().to_vec(), v),
            None => d.remove(key.as_bytes()),
        };
        Value::Dict(d)
    }

    #[test]
    fn single_file() {
        let bytes = torrent(single_info(40_000, 16_384, 3));
        let m = parse(&bytes).unwrap();
        assert_eq!(m.info.name, "file.bin");
        assert!(!m.info.multi_file);
        assert_eq!(
            m.info.files,
            vec![FileEntry {
                path: vec!["file.bin".into()],
                length: 40_000
            }]
        );
        assert_eq!(m.info.total_length, 40_000);
        assert_eq!(m.info.piece_count(), 3);
        assert_eq!(m.info.piece_size(0), Some(16_384));
        assert_eq!(m.info.piece_size(2), Some(40_000 - 2 * 16_384));
        assert_eq!(m.info.piece_size(3), None);
        assert_eq!(
            m.announce_tiers,
            vec![vec!["http://tracker.example/announce".to_string()]]
        );
        assert!(!m.info.private);
        let raw = bencode::raw_dict_value(&bytes, b"info").unwrap().unwrap();
        assert_eq!(m.info_bytes, raw);
        assert_eq!(m.info_hash, info_hash_of(raw));
    }

    #[test]
    fn info_hash_is_sha1_of_raw_span() {
        // SHA-1 of "abc" (FIPS 180 example).
        assert_eq!(
            info_hash_of(b"abc").to_hex(),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
    }

    #[test]
    fn multi_file_and_utf8_keys() {
        let info = Value::dict([
            ("name", s("legacy")),
            ("name.utf-8", s("dir")),
            ("piece length", Value::Int(32_768)),
            ("pieces", hashes(2)),
            ("private", Value::Int(1)),
            (
                "files",
                Value::from(vec![
                    Value::dict([
                        ("length", Value::Int(30_000)),
                        ("path", Value::from(vec![s("a"), s("b.txt")])),
                    ]),
                    Value::dict([
                        ("length", Value::Int(10_000)),
                        ("path", Value::from(vec![s("old")])),
                        ("path.utf-8", Value::from(vec![s("new")])),
                    ]),
                ]),
            ),
        ]);
        let m = parse(&torrent(info)).unwrap();
        assert_eq!(m.info.name, "dir");
        assert!(m.info.multi_file);
        assert!(m.info.private);
        assert_eq!(m.info.files.len(), 2);
        assert_eq!(m.info.files[0].path, vec!["a".to_string(), "b.txt".into()]);
        assert_eq!(m.info.files[1].path, vec!["new".to_string()]);
        assert_eq!(m.info.total_length, 40_000);
    }

    #[test]
    fn announce_list_tiers() {
        let bytes = bencode::encode(&Value::dict([
            ("announce", s("http://fallback/a")),
            (
                "announce-list",
                Value::from(vec![
                    Value::from(vec![s("http://a/1"), s("udp://b/2")]),
                    Value::List(vec![]),
                    Value::from(vec![s("http://a/1"), s("https://c/3"), Value::Int(5)]),
                ]),
            ),
            ("comment", s("hello")),
            ("created by", s("waypoint")),
            ("creation date", Value::Int(1_700_000_000)),
            ("info", single_info(10, 16, 1)),
        ]));
        let m = parse(&bytes).unwrap();
        assert_eq!(
            m.announce_tiers,
            vec![
                vec!["http://a/1".to_string(), "udp://b/2".into()],
                vec!["https://c/3".to_string()]
            ]
        );
        assert_eq!(m.comment.as_deref(), Some("hello"));
        assert_eq!(m.created_by.as_deref(), Some("waypoint"));
        assert_eq!(m.creation_date, Some(1_700_000_000));
    }

    #[test]
    fn no_trackers_is_fine() {
        let bytes = bencode::encode(&Value::dict([("info", single_info(10, 16, 1))]));
        assert!(parse(&bytes).unwrap().announce_tiers.is_empty());
    }

    #[test]
    fn missing_fields() {
        let info = single_info(10, 16, 1);
        for (key, err) in [
            ("name", MetainfoError::MissingField("name")),
            ("piece length", MetainfoError::MissingField("piece length")),
            ("pieces", MetainfoError::MissingField("pieces")),
            ("length", MetainfoError::MissingField("length or files")),
        ] {
            assert_eq!(parse(&torrent(with(&info, key, None))), Err(err), "{key}");
        }
        let no_info = bencode::encode(&Value::dict([("announce", s("x"))]));
        assert_eq!(parse(&no_info), Err(MetainfoError::MissingField("info")));
    }

    #[test]
    fn wrong_types() {
        let info = single_info(10, 16, 1);
        assert_eq!(parse(b"i5e"), Err(MetainfoError::NotADict));
        assert_eq!(
            parse(&torrent(with(&info, "piece length", Some(s("16"))))),
            Err(MetainfoError::WrongType("piece length"))
        );
        assert_eq!(
            parse(&torrent(with(&info, "pieces", Some(Value::Int(1))))),
            Err(MetainfoError::WrongType("pieces"))
        );
        assert_eq!(
            parse(&torrent(with(&info, "name", Some(Value::Int(1))))),
            Err(MetainfoError::WrongType("name"))
        );
        assert_eq!(
            parse(&torrent(with(&info, "length", Some(s("10"))))),
            Err(MetainfoError::WrongType("length"))
        );
        assert_eq!(
            parse(&torrent(s("x"))),
            Err(MetainfoError::WrongType("info"))
        );
        let bad_files = with(&with(&info, "length", None), "files", Some(Value::Int(3)));
        assert_eq!(
            parse(&torrent(bad_files)),
            Err(MetainfoError::WrongType("files"))
        );
        assert!(matches!(parse(b"d4:info"), Err(MetainfoError::Bencode(_))));
    }

    #[test]
    fn bad_values() {
        let info = single_info(10, 16, 1);
        for pl in [0, -1, i64::from(PIECE_LENGTH_MAX) + 1] {
            assert!(matches!(
                parse(&torrent(with(&info, "piece length", Some(Value::Int(pl))))),
                Err(MetainfoError::InvalidValue(_))
            ));
        }
        assert!(matches!(
            parse(&torrent(with(&info, "length", Some(Value::Int(-5))))),
            Err(MetainfoError::InvalidValue(_))
        ));
        assert!(matches!(
            parse(&torrent(with(&info, "length", Some(Value::Int(0))))),
            Err(MetainfoError::InvalidValue(_))
        ));
        assert!(matches!(
            parse(&torrent(with(&info, "name", Some(s(""))))),
            Err(MetainfoError::InvalidValue(_))
        ));
        let both = with(&info, "files", Some(Value::List(vec![])));
        assert!(matches!(
            parse(&torrent(both)),
            Err(MetainfoError::InvalidValue(_))
        ));
    }

    #[test]
    fn bad_pieces_length() {
        let info = with(
            &single_info(10, 16, 1),
            "pieces",
            Some(Value::from(vec![0u8; 21])),
        );
        assert_eq!(
            parse(&torrent(info)),
            Err(MetainfoError::BadPiecesLength(21))
        );
    }

    #[test]
    fn mismatched_totals() {
        // 40 000 bytes at 16 KiB needs 3 pieces.
        assert_eq!(
            parse(&torrent(single_info(40_000, 16_384, 2))),
            Err(MetainfoError::PieceCountMismatch {
                expected: 3,
                actual: 2
            })
        );
        assert_eq!(
            parse(&torrent(single_info(40_000, 16_384, 4))),
            Err(MetainfoError::PieceCountMismatch {
                expected: 3,
                actual: 4
            })
        );
    }

    #[test]
    fn length_overflow() {
        let info = Value::dict([
            ("name", s("d")),
            ("piece length", Value::Int(16)),
            ("pieces", hashes(1)),
            (
                "files",
                Value::from(vec![
                    Value::dict([
                        ("length", Value::Int(i64::MAX)),
                        ("path", Value::from(vec![s("a")])),
                    ]),
                    Value::dict([
                        ("length", Value::Int(i64::MAX)),
                        ("path", Value::from(vec![s("b")])),
                    ]),
                    Value::dict([
                        ("length", Value::Int(i64::MAX)),
                        ("path", Value::from(vec![s("c")])),
                    ]),
                ]),
            ),
        ]);
        assert_eq!(parse(&torrent(info)), Err(MetainfoError::LengthOverflow));
    }

    #[test]
    fn empty_paths() {
        for path in [Value::List(vec![]), Value::from(vec![s("")])] {
            let info = Value::dict([
                ("name", s("d")),
                ("piece length", Value::Int(16)),
                ("pieces", hashes(1)),
                (
                    "files",
                    Value::from(vec![Value::dict([
                        ("length", Value::Int(5)),
                        ("path", path),
                    ])]),
                ),
            ]);
            assert_eq!(parse(&torrent(info)), Err(MetainfoError::EmptyPath));
        }
    }

    #[test]
    fn v2_only_rejected_hybrid_accepted() {
        let v2 = Value::dict([
            ("name", s("x")),
            ("meta version", Value::Int(2)),
            ("piece length", Value::Int(16_384)),
            (
                "file tree",
                Value::dict([(
                    "x",
                    Value::dict([("", Value::dict([("length", Value::Int(5))]))]),
                )]),
            ),
        ]);
        assert_eq!(parse(&torrent(v2)), Err(MetainfoError::UnsupportedV2));

        let hybrid = with(
            &with(&single_info(10, 16, 1), "meta version", Some(Value::Int(2))),
            "file tree",
            Some(Value::dict([(
                "file.bin",
                Value::dict([("", Value::dict([("length", Value::Int(10))]))]),
            )])),
        );
        let m = parse(&torrent(hybrid)).unwrap();
        assert_eq!(m.info.total_length, 10);
    }

    #[test]
    fn too_large_rejected_first() {
        let big = vec![b'x'; limits::TORRENT_FILE_MAX + 1];
        assert_eq!(parse(&big), Err(MetainfoError::TooLarge(big.len())));
    }

    #[test]
    fn from_info_bytes_matches_parse() {
        let bytes = torrent(single_info(40_000, 16_384, 3));
        let full = parse(&bytes).unwrap();
        let bare = from_info_bytes(&full.info_bytes).unwrap();
        assert_eq!(bare.info_hash, full.info_hash);
        assert_eq!(bare.info, full.info);
        assert!(bare.announce_tiers.is_empty());
    }

    #[test]
    fn info_hash_uses_raw_bytes_not_reencoding() {
        // Unsorted keys inside info: a re-encoding would sort them and change the hash.
        let info = b"d6:pieces20:aaaaaaaaaaaaaaaaaaaa4:name1:x12:piece lengthi16e6:lengthi10ee";
        let mut bytes = b"d4:info".to_vec();
        bytes.extend_from_slice(info);
        bytes.push(b'e');
        let m = parse(&bytes).unwrap();
        assert_eq!(m.info_hash, info_hash_of(info));
        assert_eq!(m.info_bytes, info.to_vec());
    }

    #[test]
    fn random_bytes_never_panic() {
        let mut rng = Rng::new(0x5eed_0002);
        for _ in 0..2_000 {
            let len = rng.below(300) as usize;
            let bytes = rng.bytes(len);
            let _ = parse(&bytes);
            let _ = from_info_bytes(&bytes);
        }
        // Mutations of a valid torrent reach deeper code paths.
        let base = torrent(single_info(40_000, 16_384, 3));
        for _ in 0..2_000 {
            let mut b = base.clone();
            for _ in 0..=rng.below(4) {
                let i = rng.below(b.len() as u64) as usize;
                b[i] = rng.next_u64() as u8;
            }
            let _ = parse(&b);
        }
    }

    #[test]
    fn round_trip_through_bencode() {
        // Re-encoding the parsed info dictionary gives back the same metainfo.
        let bytes = torrent(single_info(40_000, 16_384, 3));
        let m = parse(&bytes).unwrap();
        let again =
            from_info_bytes(&bencode::encode(&bencode::decode(&m.info_bytes).unwrap())).unwrap();
        assert_eq!(again.info, m.info);
        assert_eq!(again.info_hash, m.info_hash);
    }
}
