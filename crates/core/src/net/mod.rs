//! Networking plumbing. `rate` is pure, `dial` and `http` are edge.

pub mod dial;
pub mod http;
pub mod rate;
pub mod socks5;
