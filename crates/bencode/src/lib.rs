//! Bencode encoding and decoding (BEP 3), written by hand with no dependencies.
//!
//! Pure functions over byte slices: no IO lives here. The decoder is strict:
//! integers must be canonical, duplicate dictionary keys are rejected, and
//! nesting is capped at [`MAX_DEPTH`] so hostile input cannot overflow the
//! stack. Unsorted dictionary keys are accepted; [`encode`] always writes
//! sorted keys.
//!
//! Memory is bounded too. A tiny input such as `le` or `d0:i0ee` becomes a much
//! larger tree in memory (a [`Value`] is 32 bytes, a non-empty dictionary node
//! several hundred), so every decode call charges each value its estimated heap
//! cost against a budget of [`COST_PER_INPUT_BYTE`] times the input length
//! (at least [`MIN_DECODE_BUDGET`]), never more than [`MAX_DECODE_COST`].
//! Going over returns [`Error::TooManyValues`]. The estimate ignores spare `Vec`
//! capacity, so the real peak can be up to about twice the budget.
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Deepest allowed nesting of lists and dictionaries.
pub const MAX_DEPTH: usize = 64;

/// Estimated heap bytes one decode call may build per input byte. Real torrents,
/// even with many tiny files, stay well under this (about 35 at worst).
pub const COST_PER_INPUT_BYTE: usize = 64;

/// Smallest decode budget in estimated heap bytes, so short inputs are never starved.
pub const MIN_DECODE_BUDGET: usize = 64 * 1024;

/// Largest decode budget in estimated heap bytes, whatever the input length.
pub const MAX_DECODE_COST: usize = 256 * 1024 * 1024;

/// Estimated heap bytes charged per value: its slot in a list or dictionary.
const VALUE_COST: usize = 32;
/// Charged when a dictionary gets its first key (a B-tree leaf node).
const DICT_NODE_COST: usize = 640;
/// Charged per dictionary entry: the key's `Vec` header plus a share of node space.
const DICT_ENTRY_COST: usize = 24 + 64;

/// The decode budget for an input of `len` bytes.
fn decode_budget(len: usize) -> usize {
    len.saturating_mul(COST_PER_INPUT_BYTE)
        .clamp(MIN_DECODE_BUDGET, MAX_DECODE_COST)
}

/// A decoded bencode value. Dictionary keys are raw byte strings, kept sorted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// An integer, `i42e`.
    Int(i64),
    /// A byte string, `4:spam`. Not necessarily UTF-8.
    Bytes(Vec<u8>),
    /// A list, `l...e`.
    List(Vec<Value>),
    /// A dictionary, `d...e`, keyed by raw byte strings.
    Dict(BTreeMap<Vec<u8>, Value>),
}

impl Value {
    /// The integer, if this is an `Int`.
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(n) => Some(*n),
            _ => None,
        }
    }

    /// The raw bytes, if this is a byte string.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    /// The byte string as UTF-8 text, if it is a byte string and valid UTF-8.
    pub fn as_str(&self) -> Option<&str> {
        self.as_bytes().and_then(|b| std::str::from_utf8(b).ok())
    }

    /// The items, if this is a list.
    pub fn as_list(&self) -> Option<&[Value]> {
        match self {
            Value::List(items) => Some(items),
            _ => None,
        }
    }

    /// The map, if this is a dictionary.
    pub fn as_dict(&self) -> Option<&BTreeMap<Vec<u8>, Value>> {
        match self {
            Value::Dict(map) => Some(map),
            _ => None,
        }
    }

    /// Looks up a key in a dictionary. `None` if absent or if this is not a dictionary.
    pub fn get(&self, key: &[u8]) -> Option<&Value> {
        self.as_dict().and_then(|map| map.get(key))
    }

    /// Builds a dictionary from key and value pairs. A later duplicate key wins.
    pub fn dict<K: AsRef<[u8]>>(pairs: impl IntoIterator<Item = (K, Value)>) -> Value {
        Value::Dict(
            pairs
                .into_iter()
                .map(|(k, v)| (k.as_ref().to_vec(), v))
                .collect(),
        )
    }
}

impl From<i64> for Value {
    fn from(n: i64) -> Self {
        Value::Int(n)
    }
}

impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Value::Bytes(s.as_bytes().to_vec())
    }
}

impl From<String> for Value {
    fn from(s: String) -> Self {
        Value::Bytes(s.into_bytes())
    }
}

impl From<Vec<u8>> for Value {
    fn from(b: Vec<u8>) -> Self {
        Value::Bytes(b)
    }
}

impl From<&[u8]> for Value {
    fn from(b: &[u8]) -> Self {
        Value::Bytes(b.to_vec())
    }
}

impl From<Vec<Value>> for Value {
    fn from(items: Vec<Value>) -> Self {
        Value::List(items)
    }
}

/// Why decoding failed. Each variant carries the byte offset where the problem was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The input ended early. Offset is where more bytes were needed; for a
    /// string length that runs past the end, it is the input length.
    UnexpectedEnd(usize),
    /// A byte that cannot start a value here, or a dictionary key that is not a byte string.
    InvalidByte(usize),
    /// A malformed integer or string length: empty, leading zero, `-0`,
    /// stray character or overflow. Offset is the first byte of the number,
    /// or the stray byte.
    InvalidInt(usize),
    /// Bytes left after one complete value (offset of the first extra byte).
    TrailingData(usize),
    /// Nesting deeper than [`MAX_DEPTH`] (offset of the opening `l` or `d` too many).
    DepthExceeded(usize),
    /// The same dictionary key appears twice (offset of the second key).
    DuplicateKey(usize),
    /// Decoding would build more in memory than the call's budget allows
    /// (see the crate docs). Offset is the value that went over.
    TooManyValues(usize),
}

impl Error {
    /// The byte offset where decoding failed.
    pub fn offset(&self) -> usize {
        match *self {
            Error::UnexpectedEnd(o)
            | Error::InvalidByte(o)
            | Error::InvalidInt(o)
            | Error::TrailingData(o)
            | Error::DepthExceeded(o)
            | Error::DuplicateKey(o)
            | Error::TooManyValues(o) => o,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Error::UnexpectedEnd(o) => write!(f, "bencode: unexpected end of input at byte {o}"),
            Error::InvalidByte(o) => write!(f, "bencode: invalid byte at {o}"),
            Error::InvalidInt(o) => write!(f, "bencode: invalid integer at byte {o}"),
            Error::TrailingData(o) => write!(f, "bencode: trailing data at byte {o}"),
            Error::DepthExceeded(o) => {
                write!(f, "bencode: nesting deeper than {MAX_DEPTH} at byte {o}")
            }
            Error::DuplicateKey(o) => write!(f, "bencode: duplicate dictionary key at byte {o}"),
            Error::TooManyValues(o) => {
                write!(f, "bencode: too many values for the input size at byte {o}")
            }
        }
    }
}

impl std::error::Error for Error {}

/// Decodes one complete bencode value. Trailing bytes are an error.
pub fn decode(input: &[u8]) -> Result<Value, Error> {
    let (value, used) = decode_prefix(input)?;
    if used != input.len() {
        return Err(Error::TrailingData(used));
    }
    Ok(value)
}

/// Decodes one value from the start of `input` and returns it with the number of bytes used.
/// Whatever follows is left alone (BEP 9 metadata messages carry a binary tail).
pub fn decode_prefix(input: &[u8]) -> Result<(Value, usize), Error> {
    let mut p = Parser::new(input);
    let value = p.value(0)?;
    Ok((value, p.pos))
}

/// Returns the exact original bytes of the value stored under `key` in a top level dictionary.
///
/// The whole input must be one valid bencode value with no trailing data. Returns
/// `Ok(None)` if the key is absent or the top level value is not a dictionary.
/// Used to hash the `info` dictionary over its original bytes, never a re-encoding.
pub fn raw_dict_value<'a>(input: &'a [u8], key: &[u8]) -> Result<Option<&'a [u8]>, Error> {
    let mut p = Parser::new(input);
    if p.peek()? != b'd' {
        decode(input)?;
        return Ok(None);
    }
    p.pos = 1;
    let mut seen = BTreeSet::new();
    let mut found = None;
    loop {
        if p.peek()? == b'e' {
            p.pos += 1;
            break;
        }
        let key_at = p.pos;
        let k = p.key()?;
        p.charge(DICT_ENTRY_COST.saturating_add(k.len()), key_at)?;
        let start = p.pos;
        p.value(1)?;
        let span = input.get(start..p.pos).ok_or(Error::UnexpectedEnd(p.pos))?;
        if k == key {
            found = Some(span);
        }
        if !seen.insert(k) {
            return Err(Error::DuplicateKey(key_at));
        }
    }
    if p.pos != input.len() {
        return Err(Error::TrailingData(p.pos));
    }
    Ok(found)
}

struct Parser<'a> {
    input: &'a [u8],
    pos: usize,
    /// Estimated heap bytes this call may still build.
    budget: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a [u8]) -> Self {
        Parser {
            input,
            pos: 0,
            budget: decode_budget(input.len()),
        }
    }

    /// Takes `cost` estimated heap bytes from the budget, before allocating them.
    fn charge(&mut self, cost: usize, at: usize) -> Result<(), Error> {
        self.budget = self
            .budget
            .checked_sub(cost)
            .ok_or(Error::TooManyValues(at))?;
        Ok(())
    }

    fn peek(&self) -> Result<u8, Error> {
        self.input
            .get(self.pos)
            .copied()
            .ok_or(Error::UnexpectedEnd(self.pos))
    }

    /// Parses one value. `depth` is the number of containers already open around it.
    fn value(&mut self, depth: usize) -> Result<Value, Error> {
        let at = self.pos;
        let first = self.peek()?;
        self.charge(VALUE_COST, at)?;
        match first {
            b'i' => self.int().map(Value::Int),
            b'0'..=b'9' => {
                let b = self.bytes()?;
                self.charge(b.len(), at)?;
                Ok(Value::Bytes(b.to_vec()))
            }
            b'l' => {
                if depth >= MAX_DEPTH {
                    return Err(Error::DepthExceeded(at));
                }
                self.pos += 1;
                let mut items = Vec::new();
                while self.peek()? != b'e' {
                    items.push(self.value(depth + 1)?);
                }
                self.pos += 1;
                Ok(Value::List(items))
            }
            b'd' => {
                if depth >= MAX_DEPTH {
                    return Err(Error::DepthExceeded(at));
                }
                self.pos += 1;
                let mut map = BTreeMap::new();
                while self.peek()? != b'e' {
                    let key_at = self.pos;
                    let k = self.key()?;
                    let node = if map.is_empty() { DICT_NODE_COST } else { 0 };
                    let cost = DICT_ENTRY_COST.saturating_add(node).saturating_add(k.len());
                    self.charge(cost, key_at)?;
                    let k = k.to_vec();
                    let v = self.value(depth + 1)?;
                    if map.insert(k, v).is_some() {
                        return Err(Error::DuplicateKey(key_at));
                    }
                }
                self.pos += 1;
                Ok(Value::Dict(map))
            }
            _ => Err(Error::InvalidByte(at)),
        }
    }

    /// Parses a dictionary key, which must be a byte string.
    fn key(&mut self) -> Result<&'a [u8], Error> {
        match self.peek()? {
            b'0'..=b'9' => self.bytes(),
            _ => Err(Error::InvalidByte(self.pos)),
        }
    }

    /// Parses `i<digits>e` strictly.
    fn int(&mut self) -> Result<i64, Error> {
        self.pos += 1; // 'i'
        let start = self.pos;
        let negative = self.peek()? == b'-';
        if negative {
            self.pos += 1;
        }
        let digits_at = self.pos;
        let mut magnitude: u64 = 0;
        loop {
            match self.peek()? {
                b'e' => break,
                c @ b'0'..=b'9' => {
                    magnitude = magnitude
                        .checked_mul(10)
                        .and_then(|m| m.checked_add(u64::from(c - b'0')))
                        .ok_or(Error::InvalidInt(start))?;
                    self.pos += 1;
                }
                _ => return Err(Error::InvalidInt(self.pos)),
            }
        }
        let digits = self.pos - digits_at;
        let first = self.input.get(digits_at).copied();
        if digits == 0 || (first == Some(b'0') && (digits > 1 || negative)) {
            return Err(Error::InvalidInt(start));
        }
        let n = if negative {
            0i64.checked_sub_unsigned(magnitude)
        } else {
            i64::try_from(magnitude).ok()
        }
        .ok_or(Error::InvalidInt(start))?;
        self.pos += 1; // 'e'
        Ok(n)
    }

    /// Parses `<len>:<bytes>` strictly, checking the length against the remaining input
    /// before touching the bytes.
    fn bytes(&mut self) -> Result<&'a [u8], Error> {
        let start = self.pos;
        let mut len: usize = 0;
        loop {
            match self.peek()? {
                b':' => break,
                c @ b'0'..=b'9' => {
                    len = len
                        .checked_mul(10)
                        .and_then(|l| l.checked_add(usize::from(c - b'0')))
                        .ok_or(Error::InvalidInt(start))?;
                    self.pos += 1;
                }
                _ => return Err(Error::InvalidInt(self.pos)),
            }
        }
        let digits = self.pos - start;
        if digits == 0 || (digits > 1 && self.input.get(start) == Some(&b'0')) {
            return Err(Error::InvalidInt(start));
        }
        self.pos += 1; // ':'
        let remaining = self.input.len() - self.pos;
        if len > remaining {
            return Err(Error::UnexpectedEnd(self.input.len()));
        }
        let end = self.pos + len;
        let out = self
            .input
            .get(self.pos..end)
            .ok_or(Error::UnexpectedEnd(self.input.len()))?;
        self.pos = end;
        Ok(out)
    }
}

/// Encodes a value to its canonical bencode bytes (dictionary keys sorted).
pub fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(value, &mut out);
    out
}

/// Appends the canonical bencode bytes of `value` to `out`.
pub fn encode_into(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Int(n) => {
            out.push(b'i');
            out.extend_from_slice(n.to_string().as_bytes());
            out.push(b'e');
        }
        Value::Bytes(b) => encode_bytes(b, out),
        Value::List(items) => {
            out.push(b'l');
            for item in items {
                encode_into(item, out);
            }
            out.push(b'e');
        }
        Value::Dict(map) => {
            out.push(b'd');
            for (k, v) in map {
                encode_bytes(k, out);
                encode_into(v, out);
            }
            out.push(b'e');
        }
    }
}

fn encode_bytes(b: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(b.len().to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(b);
}
