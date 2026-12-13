//! BitTorrent protocol layers for waypoint.
//!
//! Protocol parsing is pure functions. Networking and disk IO stay at the edges.

pub mod dht;
pub mod magnet;
pub mod metainfo;
pub mod peer;
pub mod pieces;
pub mod storage;
pub mod tracker;
