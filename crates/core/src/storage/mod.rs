//! Pure: piece to file spans, path sanitising, resume data encoding.
//!
//! Nothing here touches the disk. `disk` is the IO edge that calls into it.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

pub mod disk;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;

use bencode::Value;

use crate::id::InfoHash;

/// Most components a sanitised path may have.
pub const MAX_PATH_COMPONENTS: usize = 64;
/// Longest component, in UTF-8 bytes, after sanitising.
pub const MAX_COMPONENT_BYTES: usize = 255;
/// Longest extension kept when an over long component is shortened.
const MAX_KEPT_EXTENSION: usize = 32;
/// Largest resume file accepted by [`ResumeData::decode`].
const RESUME_MAX: usize = 16 * 1024 * 1024;
/// Longest `subdir` or `save path` stored in resume data.
const PATH_TEXT_MAX: usize = 4096;
/// Resume format version written and accepted.
const RESUME_VERSION: i64 = 1;

// Path sanitising

/// Why a torrent path (or a set of them) was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathError {
    /// The path has no components left after dropping `.` and empty ones.
    Empty,
    /// More than [`MAX_PATH_COMPONENTS`] components.
    TooManyComponents,
    /// A `..` component.
    ParentDir,
    /// A `/` or `\` inside one component (this also covers absolute and UNC paths).
    Separator,
    /// A NUL byte inside a component.
    Nul,
    /// A component that starts with a drive letter, like `C:` or `C:x`.
    DriveLetter,
    /// A component that is nothing but dots and spaces, like `...` or `. .`.
    OnlyDotsOrSpaces,
    /// Two files map to the same path, compared without case (Windows and macOS
    /// file systems are case insensitive), or a file is also used as a directory.
    Conflict(String),
    /// The piece length is zero.
    ZeroPieceLength,
    /// Total length overflows `u64`, or the piece count does not fit in `u32`.
    TooLarge,
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PathError::Empty => f.write_str("path: empty"),
            PathError::TooManyComponents => {
                write!(f, "path: more than {MAX_PATH_COMPONENTS} components")
            }
            PathError::ParentDir => f.write_str("path: `..` component"),
            PathError::Separator => f.write_str("path: separator inside a component"),
            PathError::Nul => f.write_str("path: NUL byte"),
            PathError::DriveLetter => f.write_str("path: drive letter"),
            PathError::OnlyDotsOrSpaces => f.write_str("path: component of only dots or spaces"),
            PathError::Conflict(p) => write!(f, "path: conflicting file {p}"),
            PathError::ZeroPieceLength => f.write_str("layout: piece length is zero"),
            PathError::TooLarge => f.write_str("layout: torrent too large"),
        }
    }
}

impl std::error::Error for PathError {}

/// Turns untrusted torrent path components into a relative path that is safe
/// on every OS, whatever OS we run on.
///
/// Rejected (the whole path fails): no components, more than
/// [`MAX_PATH_COMPONENTS`], `..`, NUL, `/` or `\` inside a component (so
/// absolute paths like `/etc/passwd`, `C:\x` and `\\server\share` fail too),
/// a leading drive letter (`C:`, `C:x`), and components made only of dots and
/// spaces.
///
/// Rewritten: `.` and empty components are dropped; control characters and
/// the characters Windows forbids (`: < > " | ? *`) become `_`; trailing dots
/// and spaces are stripped (Windows would strip them silently); Windows
/// reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`,
/// `COM0` to `COM9`, `LPT0` to `LPT9`, also with an extension like `con.txt`)
/// get a `_` prefix; components over [`MAX_COMPONENT_BYTES`] are shortened at a
/// character boundary, keeping a short extension.
pub fn sanitise_path(components: &[String]) -> Result<PathBuf, PathError> {
    if components.len() > MAX_PATH_COMPONENTS {
        return Err(PathError::TooManyComponents);
    }
    let mut out = PathBuf::new();
    let mut any = false;
    for raw in components {
        if let Some(c) = sanitise_component(raw)? {
            out.push(c);
            any = true;
        }
    }
    if any { Ok(out) } else { Err(PathError::Empty) }
}

/// One component. `Ok(None)` means drop it (`.` or empty).
fn sanitise_component(raw: &str) -> Result<Option<String>, PathError> {
    if raw.is_empty() || raw == "." {
        return Ok(None);
    }
    if raw == ".." {
        return Err(PathError::ParentDir);
    }
    if raw.contains('\0') {
        return Err(PathError::Nul);
    }
    if raw.contains(['/', '\\']) {
        return Err(PathError::Separator);
    }
    let mut chars = raw.chars();
    if let (Some(a), Some(':')) = (chars.next(), chars.next())
        && a.is_ascii_alphabetic()
    {
        return Err(PathError::DriveLetter);
    }

    let replaced: String = raw
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let mut s = trim_trailing(shorten(replaced, MAX_COMPONENT_BYTES));
    if s.is_empty() {
        return Err(PathError::OnlyDotsOrSpaces);
    }
    if is_reserved(&s) {
        s = trim_trailing(shorten(format!("_{s}"), MAX_COMPONENT_BYTES));
    }
    Ok(Some(s))
}

fn trim_trailing(s: String) -> String {
    let t = s.trim_end_matches(['.', ' ']);
    if t.len() == s.len() { s } else { t.to_owned() }
}

/// Largest char boundary at or below `max`.
fn floor_boundary(s: &str, max: usize) -> usize {
    if max >= s.len() {
        return s.len();
    }
    let mut i = max;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// Shortens `s` to at most `max` bytes, keeping a short extension if there is one.
fn shorten(s: String, max: usize) -> String {
    if s.len() <= max {
        return s;
    }
    let ext = match s.rfind('.') {
        Some(dot) if dot > 0 && s.len() - dot <= MAX_KEPT_EXTENSION => s.get(dot..),
        _ => None,
    }
    .unwrap_or("");
    let stem_budget = max.saturating_sub(ext.len());
    let cut = floor_boundary(&s, stem_budget);
    let mut out = s.get(..cut).unwrap_or("").to_owned();
    out.push_str(ext);
    out
}

/// True for Windows device names, with or without an extension.
fn is_reserved(s: &str) -> bool {
    let stem = s.split('.').next().unwrap_or("").trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    match upper.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" => true,
        _ => {
            let prefix = upper.get(..3).unwrap_or("");
            let rest = upper.get(3..).unwrap_or("");
            (prefix == "COM" || prefix == "LPT")
                && matches!(
                    rest,
                    "0" | "1"
                        | "2"
                        | "3"
                        | "4"
                        | "5"
                        | "6"
                        | "7"
                        | "8"
                        | "9"
                        | "\u{b9}"
                        | "\u{b2}"
                        | "\u{b3}"
                )
        }
    }
}

// Layout

/// A contiguous run of bytes inside one file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    /// Index into [`Layout::files`].
    pub file_index: usize,
    /// Byte offset inside that file.
    pub file_offset: u64,
    /// Number of bytes.
    pub len: u32,
}

/// Maps the torrent's byte stream (pieces) onto its files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    files: Vec<(PathBuf, u64)>,
    /// Start offset of each file in the byte stream.
    starts: Vec<u64>,
    total: u64,
    piece_length: u32,
    piece_count: u32,
}

impl Layout {
    /// Sanitises every path and computes offsets. Fails on a bad path, two
    /// files with the same path, a zero piece length or an oversized torrent.
    pub fn new(files: &[(Vec<String>, u64)], piece_length: u32) -> Result<Self, PathError> {
        if piece_length == 0 {
            return Err(PathError::ZeroPieceLength);
        }
        let mut out = Vec::with_capacity(files.len());
        let mut starts = Vec::with_capacity(files.len());
        let mut seen_files = BTreeSet::new();
        let mut seen_dirs = BTreeSet::new();
        let mut total: u64 = 0;
        for (path, len) in files {
            let safe = sanitise_path(path)?;
            let first = safe
                .iter()
                .next()
                .map(|c| c.to_string_lossy().to_lowercase());
            if first.as_deref().is_some_and(is_parts_file_name) {
                return Err(PathError::Conflict(safe.to_string_lossy().into_owned()));
            }
            check_conflict(&safe, &mut seen_files, &mut seen_dirs)?;
            starts.push(total);
            total = total.checked_add(*len).ok_or(PathError::TooLarge)?;
            out.push((safe, *len));
        }
        let piece_count = u32::try_from(total.div_ceil(u64::from(piece_length)))
            .map_err(|_| PathError::TooLarge)?;
        Ok(Self {
            files: out,
            starts,
            total,
            piece_length,
            piece_count,
        })
    }

    /// Spans covering `len` bytes at `begin` inside `piece`, in order. The
    /// range is clipped to the piece and to the torrent, so the spans can
    /// total less than `len` (callers compare). Zero length files never appear.
    pub fn spans(&self, piece: u32, begin: u32, len: u32) -> Vec<Span> {
        let mut out = Vec::new();
        let piece_size = self.piece_size(piece);
        if begin >= piece_size || len == 0 {
            return out;
        }
        let len = len.min(piece_size - begin);
        let start = u64::from(piece) * u64::from(self.piece_length) + u64::from(begin);
        let end = start + u64::from(len);
        // Binary search: the last file starting at or before `start` is the
        // one holding it (a zero length file there starts past `start`, or
        // sits before it and is skipped below). Logarithmic in the file count.
        let first = self
            .starts
            .partition_point(|s| *s <= start)
            .saturating_sub(1);
        let files = self.files.get(first..).unwrap_or_default();
        let starts = self.starts.get(first..).unwrap_or_default();
        let mut pos = start;
        for (k, ((_, flen), fstart)) in files.iter().zip(starts).enumerate() {
            if pos >= end {
                break;
            }
            let fend = fstart + flen;
            if *flen == 0 || fend <= pos {
                continue;
            }
            let take = fend.min(end) - pos;
            // take <= len <= u32::MAX
            let take32 = u32::try_from(take).unwrap_or(u32::MAX);
            out.push(Span {
                file_index: first + k,
                file_offset: pos - fstart,
                len: take32,
            });
            pos += take;
        }
        out
    }

    /// Sum of all file lengths.
    pub fn total_length(&self) -> u64 {
        self.total
    }

    /// Number of pieces.
    pub fn piece_count(&self) -> u32 {
        self.piece_count
    }

    /// Nominal piece length from the metainfo.
    pub fn piece_length(&self) -> u32 {
        self.piece_length
    }

    /// Size of piece `i`: the piece length, shorter for the last piece, 0 past the end.
    pub fn piece_size(&self, i: u32) -> u32 {
        if i >= self.piece_count {
            return 0;
        }
        let start = u64::from(i) * u64::from(self.piece_length);
        let left = self.total - start;
        u32::try_from(left.min(u64::from(self.piece_length))).unwrap_or(self.piece_length)
    }

    /// Sanitised relative paths and lengths, in torrent order.
    pub fn files(&self) -> &[(PathBuf, u64)] {
        &self.files
    }

    /// First and last piece (inclusive) that file `file` touches. `None` for
    /// a zero length file or an index out of range.
    pub fn file_pieces(&self, file: usize) -> Option<(u32, u32)> {
        let (_, len) = self.files.get(file)?;
        let start = *self.starts.get(file)?;
        if *len == 0 {
            return None;
        }
        let pl = u64::from(self.piece_length);
        let first = u32::try_from(start / pl).ok()?;
        let last = u32::try_from((start + len - 1) / pl).ok()?;
        Some((first, last))
    }

    /// True when `piece` holds bytes of more than one file. Only such pieces
    /// can mix wanted and skipped files.
    pub fn is_boundary_piece(&self, piece: u32) -> bool {
        self.spans(piece, 0, self.piece_size(piece)).len() > 1
    }
}

/// Name of the side file, directly under the torrent directory, that holds
/// the bytes of boundary pieces falling in skipped files:
/// `.waypoint.<info hash hex>.parts`. Per info hash, so torrents sharing a
/// directory never share one. A torrent whose first path component looks
/// like any such name (`.waypoint.*.parts`, any case) is refused by [`Layout::new`].
pub fn parts_file_name(info_hash: &InfoHash) -> String {
    format!(".waypoint.{}.parts", info_hash.to_hex())
}

/// True for names of the `.waypoint.*.parts` form; `lower` is lower case.
fn is_parts_file_name(lower: &str) -> bool {
    lower.starts_with(".waypoint.") && lower.ends_with(".parts")
}

// File selection

/// Download priority of one file.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Default,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum FilePriority {
    /// Not wanted: the file is not created and its pieces are not requested.
    Skip,
    /// Wanted.
    #[default]
    Normal,
    /// Wanted, picked before normal pieces.
    High,
}

impl FilePriority {
    /// Byte used in resume data: 0 skip, 1 normal, 2 high.
    pub fn to_u8(self) -> u8 {
        match self {
            FilePriority::Skip => 0,
            FilePriority::Normal => 1,
            FilePriority::High => 2,
        }
    }

    /// Inverse of [`FilePriority::to_u8`].
    pub fn from_u8(b: u8) -> Option<Self> {
        match b {
            0 => Some(FilePriority::Skip),
            1 => Some(FilePriority::Normal),
            2 => Some(FilePriority::High),
            _ => None,
        }
    }

    /// True unless `Skip`.
    pub fn is_wanted(self) -> bool {
        self != FilePriority::Skip
    }
}

/// Priority of file `index`; a missing entry counts as `Normal`.
pub fn file_priority(files: &[FilePriority], index: usize) -> FilePriority {
    files.get(index).copied().unwrap_or_default()
}

/// Per piece: `None` when every file it touches is skipped, otherwise the
/// highest priority among the wanted files it touches. Missing entries in
/// `files` count as `Normal`.
pub fn piece_priorities(layout: &Layout, files: &[FilePriority]) -> Vec<Option<FilePriority>> {
    let mut out = vec![None; layout.piece_count() as usize];
    for i in 0..layout.files().len() {
        let prio = file_priority(files, i);
        if !prio.is_wanted() {
            continue;
        }
        if let Some((first, last)) = layout.file_pieces(i) {
            for slot in out
                .iter_mut()
                .skip(first as usize)
                .take((last - first) as usize + 1)
            {
                if slot.is_none_or(|p| p < prio) {
                    *slot = Some(prio);
                }
            }
        }
    }
    out
}

/// The spans of `piece` (whole piece) that fall in skipped files.
pub fn skipped_spans(layout: &Layout, files: &[FilePriority], piece: u32) -> Vec<Span> {
    layout
        .spans(piece, 0, layout.piece_size(piece))
        .into_iter()
        .filter(|s| !file_priority(files, s.file_index).is_wanted())
        .collect()
}

/// Refuses two files with the same case folded path, and a file that is also a directory.
fn check_conflict(
    path: &std::path::Path,
    files: &mut BTreeSet<String>,
    dirs: &mut BTreeSet<String>,
) -> Result<(), PathError> {
    let parts: Vec<String> = path
        .iter()
        .map(|c| c.to_string_lossy().to_lowercase())
        .collect();
    let key = parts.join("/");
    if files.contains(&key) || dirs.contains(&key) {
        return Err(PathError::Conflict(path.to_string_lossy().into_owned()));
    }
    let mut prefix = String::new();
    for part in parts.iter().take(parts.len().saturating_sub(1)) {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(part);
        if files.contains(&prefix) {
            return Err(PathError::Conflict(path.to_string_lossy().into_owned()));
        }
        dirs.insert(prefix.clone());
    }
    files.insert(key);
    Ok(())
}

// Resume data

/// Why resume data could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResumeError {
    /// Larger than the resume size cap.
    TooLarge,
    /// Not valid bencode.
    Bencode(bencode::Error),
    /// A required key is missing or has the wrong type.
    Missing(&'static str),
    /// A value is out of range or inconsistent.
    Invalid(&'static str),
}

impl fmt::Display for ResumeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ResumeError::TooLarge => f.write_str("resume: file too large"),
            ResumeError::Bencode(e) => write!(f, "resume: {e}"),
            ResumeError::Missing(k) => write!(f, "resume: missing or bad `{k}`"),
            ResumeError::Invalid(k) => write!(f, "resume: invalid `{k}`"),
        }
    }
}

impl std::error::Error for ResumeError {}

impl From<bencode::Error> for ResumeError {
    fn from(e: bencode::Error) -> Self {
        ResumeError::Bencode(e)
    }
}

/// Fast resume state saved in `<infohash>.resume`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeData {
    /// The torrent this belongs to.
    pub info_hash: InfoHash,
    /// Verified pieces, BEP 3 bitfield bytes (`piece_count` bits, spare bits zero).
    pub bitfield: Vec<u8>,
    /// Number of pieces.
    pub piece_count: u32,
    /// Per file: length on disk and modification time in seconds since the Unix epoch.
    pub files: Vec<(u64, i64)>,
    /// Bytes uploaded in total.
    pub uploaded: u64,
    /// Bytes downloaded in total.
    pub downloaded: u64,
    /// Whether the torrent was paused.
    pub paused: bool,
    /// Subdirectory under the download root, if one was chosen.
    pub subdir: Option<String>,
    /// Per file priority, same order as `files`. Resume data written before
    /// file selection existed decodes as all `Normal`, one per entry of `files`.
    pub file_priorities: Vec<FilePriority>,
    /// Absolute directory the torrent's files live in, so a torrent stays put
    /// when the download root changes. `None` in resume data written before
    /// this field existed.
    pub save_path: Option<String>,
    /// Indexes of the files this torrent created (and so may delete), sorted.
    /// Resume data written before this field existed decodes as every file,
    /// `0..files.len()`, which matches the old behaviour.
    pub owned_files: Vec<u32>,
}

fn u64_value(v: u64) -> Value {
    Value::Int(i64::try_from(v).unwrap_or(i64::MAX))
}

fn get_u64(dict: &Value, key: &'static str) -> Result<u64, ResumeError> {
    let i = dict
        .get(key.as_bytes())
        .and_then(Value::as_int)
        .ok_or(ResumeError::Missing(key))?;
    u64::try_from(i).map_err(|_| ResumeError::Invalid(key))
}

/// An optional UTF-8 string of at most [`PATH_TEXT_MAX`] bytes.
fn optional_path_text(dict: &Value, key: &'static str) -> Result<Option<String>, ResumeError> {
    match dict.get(key.as_bytes()) {
        None => Ok(None),
        Some(v) => {
            let s = v.as_str().ok_or(ResumeError::Invalid(key))?;
            if s.len() > PATH_TEXT_MAX {
                return Err(ResumeError::Invalid(key));
            }
            Ok(Some(s.to_owned()))
        }
    }
}

impl ResumeData {
    /// Encodes as a bencode dictionary.
    pub fn encode(&self) -> Vec<u8> {
        let files = self
            .files
            .iter()
            .map(|(len, mtime)| Value::List(vec![u64_value(*len), Value::Int(*mtime)]))
            .collect::<Vec<_>>();
        let mut d = BTreeMap::new();
        d.insert(b"version".to_vec(), Value::Int(RESUME_VERSION));
        d.insert(
            b"info hash".to_vec(),
            Value::Bytes(self.info_hash.as_bytes().to_vec()),
        );
        d.insert(b"bitfield".to_vec(), Value::Bytes(self.bitfield.clone()));
        d.insert(
            b"piece count".to_vec(),
            Value::Int(i64::from(self.piece_count)),
        );
        d.insert(b"files".to_vec(), Value::List(files));
        d.insert(b"uploaded".to_vec(), u64_value(self.uploaded));
        d.insert(b"downloaded".to_vec(), u64_value(self.downloaded));
        d.insert(b"paused".to_vec(), Value::Int(i64::from(self.paused)));
        if let Some(s) = &self.subdir {
            d.insert(b"subdir".to_vec(), Value::Bytes(s.as_bytes().to_vec()));
        }
        if let Some(s) = &self.save_path {
            d.insert(b"save path".to_vec(), Value::Bytes(s.as_bytes().to_vec()));
        }
        d.insert(
            b"owned files".to_vec(),
            Value::List(
                self.owned_files
                    .iter()
                    .map(|i| Value::Int(i64::from(*i)))
                    .collect(),
            ),
        );
        d.insert(
            b"file priorities".to_vec(),
            Value::Bytes(self.file_priorities.iter().map(|p| p.to_u8()).collect()),
        );
        bencode::encode(&Value::Dict(d))
    }

    /// Decodes and checks resume data. Never panics on any input.
    pub fn decode(buf: &[u8]) -> Result<Self, ResumeError> {
        if buf.len() > RESUME_MAX {
            return Err(ResumeError::TooLarge);
        }
        let root = bencode::decode(buf)?;
        if root.as_dict().is_none() {
            return Err(ResumeError::Missing("root dictionary"));
        }
        if root.get(b"version").and_then(Value::as_int) != Some(RESUME_VERSION) {
            return Err(ResumeError::Invalid("version"));
        }
        let hash: [u8; 20] = root
            .get(b"info hash")
            .and_then(Value::as_bytes)
            .ok_or(ResumeError::Missing("info hash"))?
            .try_into()
            .map_err(|_| ResumeError::Invalid("info hash"))?;
        let piece_count = u32::try_from(get_u64(&root, "piece count")?)
            .map_err(|_| ResumeError::Invalid("piece count"))?;
        let bitfield = root
            .get(b"bitfield")
            .and_then(Value::as_bytes)
            .ok_or(ResumeError::Missing("bitfield"))?
            .to_vec();
        let want_len = usize::try_from(piece_count.div_ceil(8))
            .map_err(|_| ResumeError::Invalid("piece count"))?;
        if bitfield.len() != want_len {
            return Err(ResumeError::Invalid("bitfield"));
        }
        let spare = (want_len as u64 * 8) - u64::from(piece_count);
        if spare > 0 {
            let mask = (1u8 << spare) - 1;
            if bitfield.last().is_some_and(|b| b & mask != 0) {
                return Err(ResumeError::Invalid("bitfield"));
            }
        }
        let list = root
            .get(b"files")
            .and_then(Value::as_list)
            .ok_or(ResumeError::Missing("files"))?;
        let mut files = Vec::with_capacity(list.len());
        for entry in list {
            match entry.as_list() {
                Some([len, mtime]) => {
                    let len = len
                        .as_int()
                        .and_then(|l| u64::try_from(l).ok())
                        .ok_or(ResumeError::Invalid("files"))?;
                    let mtime = mtime.as_int().ok_or(ResumeError::Invalid("files"))?;
                    files.push((len, mtime));
                }
                _ => return Err(ResumeError::Invalid("files")),
            }
        }
        let paused = match root.get(b"paused").and_then(Value::as_int) {
            Some(0) => false,
            Some(1) => true,
            Some(_) => return Err(ResumeError::Invalid("paused")),
            None => return Err(ResumeError::Missing("paused")),
        };
        let subdir = optional_path_text(&root, "subdir")?;
        let save_path = optional_path_text(&root, "save path")?;
        let owned_files = match root.get(b"owned files") {
            None => (0..u32::try_from(files.len()).map_err(|_| ResumeError::Invalid("files"))?)
                .collect(),
            Some(v) => v
                .as_list()
                .ok_or(ResumeError::Invalid("owned files"))?
                .iter()
                .map(|x| x.as_int().and_then(|i| u32::try_from(i).ok()))
                .collect::<Option<Vec<u32>>>()
                .ok_or(ResumeError::Invalid("owned files"))?,
        };
        let file_priorities = match root.get(b"file priorities") {
            None => vec![FilePriority::Normal; files.len()],
            Some(v) => v
                .as_bytes()
                .ok_or(ResumeError::Invalid("file priorities"))?
                .iter()
                .map(|b| FilePriority::from_u8(*b))
                .collect::<Option<Vec<_>>>()
                .ok_or(ResumeError::Invalid("file priorities"))?,
        };
        Ok(Self {
            info_hash: InfoHash(hash),
            bitfield,
            piece_count,
            files,
            uploaded: get_u64(&root, "uploaded")?,
            downloaded: get_u64(&root, "downloaded")?,
            paused,
            subdir,
            file_priorities,
            save_path,
            owned_files,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::Rng;

    fn s(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|p| (*p).to_owned()).collect()
    }

    fn path(parts: &[&str]) -> PathBuf {
        parts.iter().collect()
    }

    #[test]
    fn hostile_paths_rejected() {
        let long_parts = vec!["a".to_owned(); MAX_PATH_COMPONENTS + 1];
        assert_eq!(
            sanitise_path(&long_parts),
            Err(PathError::TooManyComponents)
        );
        let cases: &[(&[&str], PathError)] = &[
            (&["..", "x"], PathError::ParentDir),
            (&["a", "..", "..", "b"], PathError::ParentDir),
            (&["C:\\x"], PathError::Separator),
            (&["/etc/passwd"], PathError::Separator),
            (&["\\\\server\\share"], PathError::Separator),
            (&["a/b"], PathError::Separator),
            (&["C:x"], PathError::DriveLetter),
            (&["c:"], PathError::DriveLetter),
            (&["a:b"], PathError::DriveLetter),
            (&["a\0b"], PathError::Nul),
            (&[], PathError::Empty),
            (&["", ".", ""], PathError::Empty),
            (&["..."], PathError::OnlyDotsOrSpaces),
            (&[". ."], PathError::OnlyDotsOrSpaces),
            (&[".. "], PathError::OnlyDotsOrSpaces),
        ];
        for (input, err) in cases {
            assert_eq!(sanitise_path(&s(input)), Err(err.clone()), "{input:?}");
        }
    }

    #[test]
    fn hostile_paths_rewritten() {
        let cases: &[(&[&str], &[&str])] = &[
            (&["CON"], &["_CON"]),
            (&["con.txt"], &["_con.txt"]),
            (&["dir", "Lpt9.log"], &["dir", "_Lpt9.log"]),
            (&["com\u{b9}"], &["_com\u{b9}"]),
            (&["nul .tar.gz"], &["_nul .tar.gz"]),
            (&["CON."], &["_CON"]),
            (&["console"], &["console"]),
            (&["COM10"], &["COM10"]),
            (&["ab:c"], &["ab_c"]),
            (&["file.txt:stream"], &["file.txt_stream"]),
            (&["x."], &["x"]),
            (&["x "], &["x"]),
            (&["x. . "], &["x"]),
            (&["a\tb\x7f"], &["a_b_"]),
            (&["what?<>|*\""], &["what______"]),
            (&["a", ".", "", "b"], &["a", "b"]),
            (&[".hidden"], &[".hidden"]),
            (&["normal file.mkv"], &["normal file.mkv"]),
        ];
        for (input, want) in cases {
            assert_eq!(sanitise_path(&s(input)), Ok(path(want)), "{input:?}");
        }
    }

    #[test]
    fn long_components_shortened() {
        let long = format!("{}.mkv", "x".repeat(400));
        let out = sanitise_path(&[long]).unwrap();
        let name = out.to_str().unwrap();
        assert_eq!(name.len(), MAX_COMPONENT_BYTES);
        assert!(name.ends_with(".mkv"));

        // Multi byte characters are never split.
        let wide = "\u{3042}".repeat(200);
        let out = sanitise_path(&[wide]).unwrap();
        let name = out.to_str().unwrap();
        assert!(name.len() <= MAX_COMPONENT_BYTES);
        assert!(name.chars().all(|c| c == '\u{3042}'));

        // A reserved stem with a long tail still ends up short and safe.
        let reserved = format!("con.{}", "y".repeat(300));
        let out = sanitise_path(&[reserved]).unwrap();
        let name = out.to_str().unwrap();
        assert!(name.len() <= MAX_COMPONENT_BYTES);
        assert!(name.starts_with("_con."));
    }

    #[test]
    fn random_components_always_safe() {
        let mut rng = Rng::new(0x5a17);
        let alphabet: Vec<char> = "ab.: /\\\0\t?*CONULPT1\u{e9}\u{3042}".chars().collect();
        for _ in 0..5000 {
            let n = rng.below(4) as usize;
            let parts: Vec<String> = (0..n)
                .map(|_| {
                    let len = rng.below(12) as usize;
                    (0..len)
                        .map(|_| alphabet[rng.below(alphabet.len() as u64) as usize])
                        .collect()
                })
                .collect();
            if let Ok(p) = sanitise_path(&parts) {
                for c in p.iter() {
                    let c = c.to_str().unwrap();
                    assert!(!c.is_empty() && c != "." && c != "..");
                    assert!(!c.contains(['/', '\\', ':', '\0', '?', '*']));
                    assert!(!c.ends_with(['.', ' ']));
                    assert!(!is_reserved(c), "{c:?}");
                    assert!(c.len() <= MAX_COMPONENT_BYTES);
                }
                assert!(p.is_relative());
            }
        }
    }

    fn layout(files: &[(&[&str], u64)], pl: u32) -> Layout {
        let files: Vec<(Vec<String>, u64)> = files.iter().map(|(p, l)| (s(p), *l)).collect();
        Layout::new(&files, pl).unwrap()
    }

    fn span(file_index: usize, file_offset: u64, len: u32) -> Span {
        Span {
            file_index,
            file_offset,
            len,
        }
    }

    #[test]
    fn single_file_spans() {
        let l = layout(&[(&["a"], 100)], 32);
        assert_eq!(l.piece_count(), 4);
        assert_eq!(l.piece_size(3), 4);
        assert_eq!(l.piece_size(4), 0);
        assert_eq!(l.spans(0, 0, 32), vec![span(0, 0, 32)]);
        assert_eq!(l.spans(3, 0, 32), vec![span(0, 96, 4)]);
        assert_eq!(l.spans(1, 8, 4), vec![span(0, 40, 4)]);
        assert!(l.spans(4, 0, 1).is_empty());
        assert!(l.spans(0, 32, 1).is_empty());
    }

    #[test]
    fn spans_cross_files_and_skip_empty_ones() {
        // Stream: a[0..10] empty b c[10..25] empty d e[25..40]
        let l = layout(
            &[
                (&["a"], 10),
                (&["b"], 0),
                (&["dir", "c"], 15),
                (&["d"], 0),
                (&["e"], 15),
            ],
            16,
        );
        assert_eq!(l.total_length(), 40);
        assert_eq!(l.piece_count(), 3);
        assert_eq!(l.spans(0, 0, 16), vec![span(0, 0, 10), span(2, 0, 6)]);
        assert_eq!(l.spans(1, 0, 16), vec![span(2, 6, 9), span(4, 0, 7)]);
        assert_eq!(l.spans(2, 0, 16), vec![span(4, 7, 8)]);
        assert_eq!(l.spans(0, 10, 1), vec![span(2, 0, 1)]);
        // Clipped to the piece.
        assert_eq!(l.spans(0, 12, 100), vec![span(2, 2, 4)]);
    }

    #[test]
    fn spans_cover_every_piece_exactly() {
        let mut rng = Rng::new(9);
        for _ in 0..200 {
            let n = 1 + rng.below(6) as usize;
            let files: Vec<(Vec<String>, u64)> = (0..n)
                .map(|i| (vec![format!("f{i}")], rng.below(5) * rng.below(40)))
                .collect();
            let pl = 1 + rng.below(50) as u32;
            let l = Layout::new(&files, pl).unwrap();
            let mut next = (0usize, 0u64);
            for p in 0..l.piece_count() {
                let spans = l.spans(p, 0, pl);
                let sum: u64 = spans.iter().map(|s| u64::from(s.len)).sum();
                assert_eq!(sum, u64::from(l.piece_size(p)));
                for s in spans {
                    assert!(s.len > 0);
                    assert!(s.file_offset + u64::from(s.len) <= files[s.file_index].1);
                    // Contiguous walk through the stream.
                    if s.file_index != next.0 {
                        assert_eq!(s.file_offset, 0);
                    } else {
                        assert_eq!(s.file_offset, next.1);
                    }
                    next = (s.file_index, s.file_offset + u64::from(s.len));
                }
            }
        }
    }

    #[test]
    fn large_offsets_are_u64_safe() {
        let big = 5u64 * 1024 * 1024 * 1024; // 5 GiB
        let l = layout(&[(&["a"], big), (&["b"], big)], 1 << 20);
        assert_eq!(l.piece_count(), 10240);
        let p = 5119; // last piece fully inside a
        assert_eq!(
            l.spans(p, 0, 1 << 20),
            vec![span(0, big - (1 << 20), 1 << 20)]
        );
        assert_eq!(l.spans(5120, 0, 1 << 20), vec![span(1, 0, 1 << 20)]);
    }

    #[test]
    fn layout_errors() {
        assert_eq!(
            Layout::new(&[(s(&["a"]), 1)], 0),
            Err(PathError::ZeroPieceLength)
        );
        assert_eq!(
            Layout::new(&[(s(&["a"]), u64::MAX), (s(&["b"]), 1)], 16),
            Err(PathError::TooLarge)
        );
        assert_eq!(
            Layout::new(&[(s(&["a"]), u64::MAX)], 1),
            Err(PathError::TooLarge)
        );
        assert!(matches!(
            Layout::new(&[(s(&["A.txt"]), 1), (s(&["a.TXT"]), 1)], 16),
            Err(PathError::Conflict(_))
        ));
        assert!(matches!(
            Layout::new(&[(s(&["x"]), 1), (s(&["x", "y"]), 1)], 16),
            Err(PathError::Conflict(_))
        ));
        assert!(matches!(
            Layout::new(&[(s(&["x", "y"]), 1), (s(&["X"]), 1)], 16),
            Err(PathError::Conflict(_))
        ));
        // Two names that sanitise to the same thing also conflict.
        assert!(matches!(
            Layout::new(&[(s(&["a."]), 1), (s(&["a"]), 1)], 16),
            Err(PathError::Conflict(_))
        ));
        assert_eq!(
            Layout::new(&[(s(&[".."]), 1)], 16),
            Err(PathError::ParentDir)
        );
        let empty = Layout::new(&[(s(&["z"]), 0)], 16).unwrap();
        assert_eq!(empty.piece_count(), 0);
        assert!(empty.spans(0, 0, 16).is_empty());
    }

    fn sample_resume() -> ResumeData {
        ResumeData {
            info_hash: InfoHash([7; 20]),
            bitfield: vec![0b1010_0000, 0b1100_0000],
            piece_count: 10,
            files: vec![(100, 1_700_000_000), (0, -5), (u64::MAX >> 1, 0)],
            uploaded: 12345,
            downloaded: 999,
            paused: true,
            subdir: Some("movies/2026".to_owned()),
            file_priorities: vec![FilePriority::High, FilePriority::Skip, FilePriority::Normal],
            save_path: Some("/srv/torrents/\u{e9}t\u{e9}".to_owned()),
            owned_files: vec![0, 2],
        }
    }

    #[test]
    fn resume_owned_files() {
        let r = sample_resume();
        assert_eq!(
            ResumeData::decode(&r.encode()).unwrap().owned_files,
            vec![0, 2]
        );
        let Value::Dict(mut d) = bencode::decode(&r.encode()).unwrap() else {
            panic!("not a dict");
        };
        // Older resume data: every file counts as owned.
        assert!(d.remove(&b"owned files"[..]).is_some());
        let back = ResumeData::decode(&bencode::encode(&Value::Dict(d.clone()))).unwrap();
        assert_eq!(back.owned_files, vec![0, 1, 2]);
        d.insert(b"owned files".to_vec(), Value::List(vec![Value::Int(-1)]));
        assert_eq!(
            ResumeData::decode(&bencode::encode(&Value::Dict(d))),
            Err(ResumeError::Invalid("owned files"))
        );
    }

    #[test]
    fn spans_are_fast_with_300k_files() {
        // 300k files of 3 bytes plus a zero length file every 1000, 4 byte pieces.
        let mut files = Vec::new();
        for i in 0..300_000u32 {
            files.push((vec![format!("f{i}")], 3u64));
            if i % 1000 == 0 {
                files.push((vec![format!("z{i}")], 0u64));
            }
        }
        let l = Layout::new(&files, 4).unwrap();
        assert_eq!(l.piece_count(), 225_000);
        let t = std::time::Instant::now();
        let mut total = 0u64;
        for p in 0..l.piece_count() {
            for s in l.spans(p, 0, 4) {
                assert_ne!(l.files()[s.file_index].1, 0);
                total += u64::from(s.len);
            }
        }
        assert_eq!(total, l.total_length());
        // A linear scan per piece would take minutes here.
        assert!(t.elapsed() < std::time::Duration::from_secs(10));
        // Spot check a span that starts right after a zero length file.
        // f0 [0..3] z0 [3..3] f1 [3..6]: piece 0 is f0[0..3] + f1[0..1].
        assert_eq!(l.spans(0, 0, 4), vec![span(0, 0, 3), span(2, 0, 1)]);
    }

    #[test]
    fn resume_save_path() {
        let r = sample_resume();
        assert_eq!(
            ResumeData::decode(&r.encode()).unwrap().save_path,
            r.save_path
        );
        let none = ResumeData {
            save_path: None,
            ..r.clone()
        };
        assert_eq!(ResumeData::decode(&none.encode()), Ok(none));

        // Older resume data has no `save path` key.
        let Value::Dict(mut d) = bencode::decode(&r.encode()).unwrap() else {
            panic!("not a dict");
        };
        assert!(d.remove(&b"save path"[..]).is_some());
        let back = ResumeData::decode(&bencode::encode(&Value::Dict(d.clone()))).unwrap();
        assert_eq!(back.save_path, None);
        assert_eq!(back.subdir, r.subdir);

        // Not UTF-8, or over long, is refused.
        d.insert(b"save path".to_vec(), Value::Bytes(vec![0xff, 0xfe]));
        assert_eq!(
            ResumeData::decode(&bencode::encode(&Value::Dict(d.clone()))),
            Err(ResumeError::Invalid("save path"))
        );
        d.insert(
            b"save path".to_vec(),
            Value::Bytes(vec![b'a'; PATH_TEXT_MAX + 1]),
        );
        assert_eq!(
            ResumeData::decode(&bencode::encode(&Value::Dict(d))),
            Err(ResumeError::Invalid("save path"))
        );
    }

    #[test]
    fn resume_without_priorities_is_all_normal() {
        let r = sample_resume();
        let Value::Dict(mut d) = bencode::decode(&r.encode()).unwrap() else {
            panic!("not a dict");
        };
        assert!(d.remove(&b"file priorities"[..]).is_some());
        let old = bencode::encode(&Value::Dict(d));
        let back = ResumeData::decode(&old).unwrap();
        assert_eq!(back.file_priorities, vec![FilePriority::Normal; 3]);
        assert_eq!(back.files, r.files);

        let mut bad = r.clone();
        bad.file_priorities.clear();
        let mut bytes = bad.encode();
        // `file priorities` is now `0:`; make it hold an invalid byte.
        let at = bytes
            .windows(17)
            .position(|w| w == b"file priorities0:")
            .unwrap();
        bytes.splice(at + 15..at + 17, b"1:\x07".iter().copied());
        assert_eq!(
            ResumeData::decode(&bytes),
            Err(ResumeError::Invalid("file priorities"))
        );
    }

    #[test]
    fn priorities_per_piece() {
        use FilePriority::*;
        // a[0..10] b[10..30] c[30..35], pieces of 8: 0..8 8..16 16..24 24..32 32..35
        let l = layout(&[(&["a"], 10), (&["b"], 20), (&["c"], 5)], 8);
        assert_eq!(l.file_pieces(0), Some((0, 1)));
        assert_eq!(l.file_pieces(1), Some((1, 3)));
        assert_eq!(l.file_pieces(2), Some((3, 4)));
        assert_eq!(l.file_pieces(9), None);
        assert!(l.is_boundary_piece(1));
        assert!(!l.is_boundary_piece(2));
        assert!(l.is_boundary_piece(3));

        let p = piece_priorities(&l, &[Normal, Skip, High]);
        assert_eq!(
            p,
            vec![Some(Normal), Some(Normal), None, Some(High), Some(High)]
        );
        assert_eq!(piece_priorities(&l, &[Skip, Skip, Skip]), vec![None; 5]);
        // Missing entries count as normal.
        assert_eq!(piece_priorities(&l, &[]), vec![Some(Normal); 5]);
        assert_eq!(
            skipped_spans(&l, &[Normal, Skip, High], 1),
            vec![span(1, 0, 6)]
        );
        assert_eq!(
            skipped_spans(&l, &[Normal, Skip, High], 3),
            vec![span(1, 14, 6)]
        );
        assert!(skipped_spans(&l, &[Normal, Skip, High], 0).is_empty());

        let zero = layout(&[(&["a"], 8), (&["z"], 0), (&["b"], 8)], 8);
        assert_eq!(zero.file_pieces(1), None);
        assert_eq!(
            piece_priorities(&zero, &[Skip, High, Normal]),
            vec![None, Some(Normal)]
        );
    }

    #[test]
    fn parts_file_name_is_reserved() {
        assert!(matches!(
            Layout::new(&[(s(&[".Waypoint.Parts"]), 1)], 16),
            Err(PathError::Conflict(_))
        ));
        assert!(matches!(
            Layout::new(&[(s(&[".waypoint.parts", "x"]), 1)], 16),
            Err(PathError::Conflict(_))
        ));
        assert!(Layout::new(&[(s(&["d", ".waypoint.parts"]), 1)], 16).is_ok());
        let name = parts_file_name(&InfoHash([0xab; 20]));
        assert_eq!(name, format!(".waypoint.{}.parts", "ab".repeat(20)));
        assert!(matches!(
            Layout::new(&[(vec![name.to_uppercase()], 1)], 16),
            Err(PathError::Conflict(_))
        ));
    }

    #[test]
    fn resume_round_trip() {
        let r = sample_resume();
        assert_eq!(ResumeData::decode(&r.encode()), Ok(r.clone()));
        let r2 = ResumeData {
            subdir: None,
            paused: false,
            files: vec![],
            bitfield: vec![],
            piece_count: 0,
            ..r
        };
        assert_eq!(ResumeData::decode(&r2.encode()), Ok(r2));
    }

    #[test]
    fn resume_rejects_inconsistent() {
        let mut r = sample_resume();
        r.bitfield = vec![0xff, 0xff]; // spare bits set
        assert_eq!(
            ResumeData::decode(&r.encode()),
            Err(ResumeError::Invalid("bitfield"))
        );
        r.bitfield = vec![0];
        assert_eq!(
            ResumeData::decode(&r.encode()),
            Err(ResumeError::Invalid("bitfield"))
        );
        assert!(ResumeData::decode(b"le").is_err());
        assert!(ResumeData::decode(b"").is_err());
    }

    #[test]
    fn resume_garbage_never_panics() {
        let mut rng = Rng::new(0xbeef);
        let good = sample_resume().encode();
        for _ in 0..3000 {
            let len = rng.below(200) as usize;
            let _ = ResumeData::decode(&rng.bytes(len));
            // Mutated valid input reaches deeper code.
            let mut m = good.clone();
            for _ in 0..1 + rng.below(4) {
                let i = rng.below(m.len() as u64) as usize;
                m[i] = rng.next_u64() as u8;
            }
            let _ = ResumeData::decode(&m);
            let cut = rng.below(good.len() as u64) as usize;
            let _ = ResumeData::decode(&good[..cut]);
        }
    }
}
