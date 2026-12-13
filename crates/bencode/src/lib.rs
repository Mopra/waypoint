//! Bencode encoding and decoding, written by hand with no dependencies.
#![forbid(unsafe_code)]
//!
//! Pure functions over byte slices: no IO lives here.

use std::collections::BTreeMap;

/// A decoded bencode value. Dictionary keys are raw byte strings, kept sorted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Int(i64),
    Bytes(Vec<u8>),
    List(Vec<Value>),
    Dict(BTreeMap<Vec<u8>, Value>),
}

/// Why decoding failed, with the byte offset where it happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    UnexpectedEnd(usize),
    InvalidByte(usize),
    InvalidInt(usize),
    TrailingData(usize),
}

/// Decodes one complete bencode value. Trailing bytes are an error.
pub fn decode(_input: &[u8]) -> Result<Value, Error> {
    todo!("build plan step 1")
}

/// Encodes a value to its canonical bencode bytes.
pub fn encode(_value: &Value) -> Vec<u8> {
    todo!("build plan step 1")
}
