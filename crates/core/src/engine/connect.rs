//! Edge: outbound peer connections. Picks the transport (uTP first with a
//! short timeout, then TCP, per the transport setting), dials through
//! `net::dial` (bind address and proxy), and runs the handshakes with the
//! encryption policy (prefer falls back to plaintext on a fresh connection).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use super::{OutTransport, Shared};
use crate::id::InfoHash;
use crate::net::dial;
use crate::peer::conn::{self, BoxStream, Established, HandshakeError, Ours, Transport};
use crate::peer::mse::EncryptionPolicy;

/// How long a uTP connect may take before TCP is tried instead.
const UTP_TRY: Duration = Duration::from_secs(3);

async fn open(
    shared: &Shared,
    addr: SocketAddr,
    want: Option<Transport>,
) -> Result<(BoxStream, Transport), HandshakeError> {
    let mode = shared.out_transport();
    let utp = shared.utp.as_ref().filter(|_| mode != OutTransport::Tcp);
    if want != Some(Transport::Tcp)
        && let Some(sock) = utp
    {
        let wait = if mode == OutTransport::Utp {
            Duration::from_secs(10)
        } else {
            UTP_TRY
        };
        match tokio::time::timeout(wait, sock.connect(addr)).await {
            Ok(Ok(s)) => return Ok((Box::new(s), Transport::Utp)),
            Ok(Err(e)) if mode == OutTransport::Utp || want == Some(Transport::Utp) => {
                return Err(e.into());
            }
            Err(_) if mode == OutTransport::Utp || want == Some(Transport::Utp) => {
                return Err(HandshakeError::Io(std::io::ErrorKind::TimedOut.into()));
            }
            _ => {}
        }
    }
    if mode == OutTransport::Utp {
        return Err(HandshakeError::Io(std::io::ErrorKind::Unsupported.into()));
    }
    let s = dial::tcp(addr, &shared.net()).await?;
    Ok((Box::new(s), Transport::Tcp))
}

/// Connects to `addr` for `info_hash` and runs both handshakes.
pub(crate) async fn connect(
    shared: Arc<Shared>,
    addr: SocketAddr,
    info_hash: InfoHash,
    ours: Ours,
) -> Result<Established, HandshakeError> {
    let policy = shared.policy();
    let (stream, transport) = open(&shared, addr, None).await?;
    let mse = (!shared.plaintext).then_some(policy);
    let first = conn::outbound(stream, addr, transport, info_hash, ours, mse).await;
    match first {
        Ok(est) => Ok(est),
        Err(e)
            if mse.is_some()
                && policy == EncryptionPolicy::Prefer
                && !matches!(e, HandshakeError::Timeout) =>
        {
            let (stream, transport) = open(&shared, addr, Some(transport)).await?;
            conn::outbound(stream, addr, transport, info_hash, ours, None).await
        }
        Err(e) => Err(e),
    }
}
