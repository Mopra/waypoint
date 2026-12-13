//! BitTorrent protocol layers for waypoint.
//!
//! Light Onion: pure protocol modules are innermost (no sockets, files, clocks
//! or tokio), `app` holds commands and queries, and `net`, `engine` and the
//! `*::client`, `*::conn`, `*::disk`, `*::node` modules are the IO edge.
#![forbid(unsafe_code)]

pub mod app;
pub mod dht;
pub mod engine;
pub mod id;
pub mod limits;
pub mod magnet;
pub mod metainfo;
pub mod net;
pub mod peer;
pub mod pieces;
pub mod storage;
#[doc(hidden)]
pub mod testkit;
pub mod tracker;
pub mod utp;
