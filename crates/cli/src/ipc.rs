//! IPC frames, client and server over a local socket or named pipe.
//!
//! Frame: a `u32` big endian length, then that many bytes of JSON, at most
//! `limits::IPC_FRAME_MAX`. The first frame from a client is a [`Hello`] with
//! the token from `ipc.token` and the protocol version; the server answers
//! with a [`HelloAck`] and closes on a wrong token or version. After that each
//! client frame is an `app::Request` and each server frame its `app::Reply`.
//!
//! Unix: a socket in a 0700 directory. Windows: a named pipe created with
//! `first_pipe_instance(true)` and `reject_remote_clients(true)`. There is no
//! TCP control port.

use std::fmt;
use std::future::Future;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::task::JoinSet;

use waypoint_core::app::{AppError, PROTOCOL_VERSION, Reply, Request};
use waypoint_core::limits::IPC_FRAME_MAX;

/// Largest hello frame, read before the client is trusted.
const HELLO_MAX: usize = 4096;
/// Time a new client has to send its hello.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// Time in flight requests get to finish at shutdown.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);
/// Largest token file read.
const TOKEN_FILE_MAX: u64 = 256;

/// The daemon's address: a socket path on Unix, a pipe name on Windows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint(pub String);

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The first client frame.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    /// `app::PROTOCOL_VERSION` of the client.
    pub version: u32,
    /// Contents of `ipc.token`.
    pub token: String,
}

/// The server's answer to [`Hello`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloAck {
    /// True when the client may send requests.
    pub ok: bool,
    /// The server's protocol version.
    pub version: u32,
    /// Why not, when `ok` is false.
    pub message: Option<String>,
}

/// IPC failures.
#[derive(Debug)]
pub enum IpcError {
    /// No daemon is listening.
    NotRunning,
    /// Another daemon already owns the endpoint.
    AlreadyRunning,
    /// A frame over the size cap.
    TooLarge(usize),
    /// A frame that is not the expected JSON.
    BadFrame(String),
    /// The daemon refused our token.
    BadToken,
    /// Client and daemon speak different protocol versions.
    VersionMismatch {
        /// Ours.
        ours: u32,
        /// The daemon's.
        theirs: u32,
    },
    /// The other side closed the connection.
    Closed,
    /// Any other IO error.
    Io(io::Error),
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRunning => f.write_str("the waypoint daemon is not running"),
            Self::AlreadyRunning => {
                f.write_str("a waypoint daemon is already running for this user")
            }
            Self::TooLarge(n) => write!(
                f,
                "IPC frame of {n} bytes is over the {IPC_FRAME_MAX} byte cap"
            ),
            Self::BadFrame(m) => write!(f, "bad IPC frame: {m}"),
            Self::BadToken => f.write_str("the daemon refused the IPC token; restart the daemon"),
            Self::VersionMismatch { ours, theirs } => write!(
                f,
                "the running daemon speaks protocol version {theirs}, this wp speaks {ours}; \
                 stop the old daemon process and run the command again"
            ),
            Self::Closed => f.write_str("the daemon closed the connection"),
            Self::Io(e) => write!(f, "IPC: {e}"),
        }
    }
}

impl std::error::Error for IpcError {}

impl From<io::Error> for IpcError {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            Self::Closed
        } else {
            Self::Io(e)
        }
    }
}

// Frames

/// Writes one frame. Refuses values whose JSON is over `IPC_FRAME_MAX`.
pub async fn write_frame<W, T>(w: &mut W, value: &T) -> Result<(), IpcError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let body = serde_json::to_vec(value).map_err(|e| IpcError::BadFrame(e.to_string()))?;
    let len = u32::try_from(body.len())
        .ok()
        .filter(|n| *n as usize <= IPC_FRAME_MAX)
        .ok_or(IpcError::TooLarge(body.len()))?;
    let mut frame = Vec::with_capacity(body.len() + 4);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&body);
    w.write_all(&frame).await?;
    w.flush().await?;
    Ok(())
}

/// Reads one frame of at most `max` bytes. `Ok(None)` on a clean close before
/// a new frame. The length is checked before anything is allocated.
pub async fn read_frame<R, T>(r: &mut R, max: usize) -> Result<Option<T>, IpcError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut len = [0u8; 4];
    match r.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len) as usize;
    if len > max {
        return Err(IpcError::TooLarge(len));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    serde_json::from_slice(&body)
        .map(Some)
        .map_err(|e| IpcError::BadFrame(e.to_string()))
}

// Token file

/// Writes the token, readable by this user only on Unix.
pub fn write_token(path: &Path, token: &str) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // An older file keeps its mode on open: fix it before writing.
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    io::Write::write_all(&mut file, token.as_bytes())
}

/// Reads the token written by the daemon.
pub fn read_token(path: &Path) -> Result<String, IpcError> {
    let meta = std::fs::metadata(path).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => IpcError::NotRunning,
        _ => IpcError::Io(e),
    })?;
    if meta.len() > TOKEN_FILE_MAX {
        return Err(IpcError::BadFrame("ipc.token is too large".into()));
    }
    Ok(std::fs::read_to_string(path)?.trim().to_owned())
}

fn tokens_match(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

// Streams

/// A connected byte stream, socket or pipe.
pub trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}
/// A boxed [`Duplex`].
pub type Stream = Box<dyn Duplex>;

/// Accepts clients on the endpoint.
pub struct Listener {
    #[cfg(unix)]
    inner: tokio::net::UnixListener,
    #[cfg(unix)]
    path: std::path::PathBuf,
    #[cfg(windows)]
    name: String,
    #[cfg(windows)]
    next: tokio::net::windows::named_pipe::NamedPipeServer,
}

/// Claims the endpoint. Fails with `AlreadyRunning` when a daemon owns it.
#[cfg(windows)]
pub async fn bind(endpoint: &Endpoint) -> Result<Listener, IpcError> {
    use tokio::net::windows::named_pipe::ServerOptions;
    let next = ServerOptions::new()
        .first_pipe_instance(true)
        .reject_remote_clients(true)
        .create(&endpoint.0)
        .map_err(|e| match e.kind() {
            io::ErrorKind::PermissionDenied => IpcError::AlreadyRunning,
            _ => IpcError::Io(e),
        })?;
    Ok(Listener {
        name: endpoint.0.clone(),
        next,
    })
}

/// Claims the endpoint. Fails with `AlreadyRunning` when a daemon owns it.
#[cfg(unix)]
pub async fn bind(endpoint: &Endpoint) -> Result<Listener, IpcError> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let path = std::path::PathBuf::from(&endpoint.0);
    if let Some(dir) = path.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    if path.exists() {
        if tokio::net::UnixStream::connect(&path).await.is_ok() {
            return Err(IpcError::AlreadyRunning);
        }
        std::fs::remove_file(&path)?;
    }
    let inner = tokio::net::UnixListener::bind(&path)?;
    Ok(Listener { inner, path })
}

impl Listener {
    /// Waits for the next client.
    pub async fn accept(&mut self) -> io::Result<Stream> {
        #[cfg(windows)]
        {
            use tokio::net::windows::named_pipe::ServerOptions;
            self.next.connect().await?;
            let fresh = ServerOptions::new()
                .reject_remote_clients(true)
                .create(&self.name)?;
            Ok(Box::new(std::mem::replace(&mut self.next, fresh)))
        }
        #[cfg(unix)]
        {
            let (s, _) = self.inner.accept().await?;
            Ok(Box::new(s))
        }
    }
}

#[cfg(unix)]
impl Drop for Listener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Opens a raw connection. `NotRunning` when nothing listens.
pub async fn connect_stream(endpoint: &Endpoint) -> Result<Stream, IpcError> {
    #[cfg(windows)]
    {
        use tokio::net::windows::named_pipe::ClientOptions;
        const ERROR_PIPE_BUSY: i32 = 231;
        for _ in 0..100 {
            match ClientOptions::new().open(&endpoint.0) {
                Ok(c) => return Ok(Box::new(c)),
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(IpcError::NotRunning),
                Err(e) => return Err(e.into()),
            }
        }
        Err(IpcError::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            "daemon pipe stays busy",
        )))
    }
    #[cfg(unix)]
    {
        match tokio::net::UnixStream::connect(&endpoint.0).await {
            Ok(s) => Ok(Box::new(s)),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) =>
            {
                Err(IpcError::NotRunning)
            }
            Err(e) => Err(e.into()),
        }
    }
}

// Client

/// A connection that passed the hello.
pub struct Client {
    stream: Stream,
}

impl Client {
    /// Connects and sends the hello with `token`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub async fn connect(endpoint: &Endpoint, token: &str) -> Result<Self, IpcError> {
        Self::handshake(connect_stream(endpoint).await?, token).await
    }

    /// Sends the hello on an open stream and checks the answer.
    pub async fn handshake(mut stream: Stream, token: &str) -> Result<Self, IpcError> {
        let hello = Hello {
            version: PROTOCOL_VERSION,
            token: token.to_owned(),
        };
        write_frame(&mut stream, &hello).await?;
        let ack: HelloAck = read_frame(&mut stream, HELLO_MAX)
            .await?
            .ok_or(IpcError::Closed)?;
        if ack.version != PROTOCOL_VERSION {
            return Err(IpcError::VersionMismatch {
                ours: PROTOCOL_VERSION,
                theirs: ack.version,
            });
        }
        if !ack.ok {
            return Err(IpcError::BadToken);
        }
        Ok(Self { stream })
    }

    /// Sends one request and waits for its reply.
    pub async fn call(&mut self, req: &Request) -> Result<Reply, IpcError> {
        write_frame(&mut self.stream, req).await?;
        read_frame(&mut self.stream, IPC_FRAME_MAX)
            .await?
            .ok_or(IpcError::Closed)
    }
}

// Server

/// Serves clients until `shutdown` resolves, then gives in flight requests a
/// short grace period. Each client runs in its own task.
pub async fn serve<H, F>(
    mut listener: Listener,
    token: String,
    handler: H,
    shutdown: impl Future<Output = ()>,
) where
    H: Fn(Request) -> F + Clone + Send + Sync + 'static,
    F: Future<Output = Reply> + Send,
{
    let token: Arc<str> = token.into();
    let mut tasks = JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            accepted = listener.accept() => match accepted {
                Ok(stream) => {
                    let (token, handler) = (token.clone(), handler.clone());
                    tasks.spawn(async move {
                        if let Err(e) = serve_client(stream, &token, handler).await {
                            eprintln!("waypoint: client: {e}");
                        }
                    });
                }
                Err(e) => {
                    eprintln!("waypoint: accept: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
    drop(listener);
    let drain = async { while tasks.join_next().await.is_some() {} };
    let _ = tokio::time::timeout(SHUTDOWN_GRACE, drain).await;
    tasks.abort_all();
}

async fn serve_client<H, F>(mut stream: Stream, token: &str, handler: H) -> Result<(), IpcError>
where
    H: Fn(Request) -> F,
    F: Future<Output = Reply>,
{
    let hello: Hello = tokio::time::timeout(HELLO_TIMEOUT, read_frame(&mut stream, HELLO_MAX))
        .await
        .map_err(|_| IpcError::Closed)??
        .ok_or(IpcError::Closed)?;
    let refuse = |message: &str| HelloAck {
        ok: false,
        version: PROTOCOL_VERSION,
        message: Some(message.into()),
    };
    if hello.version != PROTOCOL_VERSION {
        write_frame(&mut stream, &refuse("protocol version mismatch")).await?;
        return Ok(());
    }
    if !tokens_match(&hello.token, token) {
        write_frame(&mut stream, &refuse("bad token")).await?;
        return Err(IpcError::BadToken);
    }
    write_frame(
        &mut stream,
        &HelloAck {
            ok: true,
            version: PROTOCOL_VERSION,
            message: None,
        },
    )
    .await?;
    loop {
        let reply = match read_frame::<_, Request>(&mut stream, IPC_FRAME_MAX).await {
            Ok(Some(req)) => handler(req).await,
            Ok(None) => return Ok(()),
            Err(IpcError::BadFrame(m)) => Err(AppError::Invalid(format!("bad request: {m}"))),
            Err(e) => return Err(e),
        };
        write_frame(&mut stream, &reply).await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use waypoint_core::app::commands::CommandOutcome;
    use waypoint_core::app::queries::{Query, QueryReply};
    use waypoint_core::app::{Origin, ReplyBody};

    fn unique_endpoint() -> Endpoint {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let tag = format!("{}-{n}", std::process::id());
        #[cfg(windows)]
        {
            Endpoint(format!(r"\\.\pipe\waypoint-test-{tag}"))
        }
        #[cfg(unix)]
        {
            let dir = std::env::temp_dir().join(format!("wp-ipc-{tag}"));
            Endpoint(dir.join("wp.sock").to_string_lossy().into_owned())
        }
    }

    async fn echo(req: Request) -> Reply {
        match req.body {
            waypoint_core::app::RequestBody::Query(Query::Stats) => {
                Ok(ReplyBody::Query(QueryReply::Stats(Default::default())))
            }
            _ => Ok(ReplyBody::Command(CommandOutcome::Done)),
        }
    }

    /// Starts a server; returns its endpoint and a sender that stops it.
    async fn server() -> (
        Endpoint,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let ep = unique_endpoint();
        let listener = bind(&ep).await.unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(serve(listener, "secret".into(), echo, async {
            let _ = rx.await;
        }));
        (ep, tx, task)
    }

    fn stats() -> Request {
        Request::query(Origin::Cli, Query::Stats)
    }

    #[tokio::test]
    async fn round_trip() {
        let (ep, stop, task) = server().await;
        let mut c = Client::connect(&ep, "secret").await.unwrap();
        let reply = c.call(&stats()).await.unwrap();
        assert!(matches!(reply, Ok(ReplyBody::Query(QueryReply::Stats(_)))));
        let reply = c
            .call(&Request::command(
                Origin::Mcp,
                waypoint_core::app::commands::Command::Shutdown,
            ))
            .await
            .unwrap();
        assert_eq!(reply, Ok(ReplyBody::Command(CommandOutcome::Done)));
        stop.send(()).unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn wrong_token_is_refused() {
        let (ep, _stop, _task) = server().await;
        assert!(matches!(
            Client::connect(&ep, "nope").await,
            Err(IpcError::BadToken)
        ));
        assert!(matches!(
            Client::connect(&ep, "secrex").await,
            Err(IpcError::BadToken)
        ));
    }

    #[tokio::test]
    async fn wrong_version_is_refused() {
        let (ep, _stop, _task) = server().await;
        let mut s = connect_stream(&ep).await.unwrap();
        write_frame(
            &mut s,
            &Hello {
                version: PROTOCOL_VERSION + 1,
                token: "secret".into(),
            },
        )
        .await
        .unwrap();
        let ack: HelloAck = read_frame(&mut s, HELLO_MAX).await.unwrap().unwrap();
        assert!(!ack.ok);
        assert_eq!(ack.version, PROTOCOL_VERSION);
        assert!(
            read_frame::<_, HelloAck>(&mut s, HELLO_MAX)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn oversized_frames() {
        // Writing refuses, reading refuses before allocating, the server hangs up.
        let big = "x".repeat(IPC_FRAME_MAX + 1);
        let mut sink = Vec::new();
        assert!(matches!(
            write_frame(&mut sink, &big).await,
            Err(IpcError::TooLarge(_))
        ));
        assert!(sink.is_empty());
        let header = u32::try_from(IPC_FRAME_MAX + 1).unwrap().to_be_bytes();
        let mut src: &[u8] = &header;
        assert!(matches!(
            read_frame::<_, String>(&mut src, IPC_FRAME_MAX).await,
            Err(IpcError::TooLarge(_))
        ));

        let (ep, _stop, _task) = server().await;
        let c = Client::connect(&ep, "secret").await.unwrap();
        let mut s = c.stream;
        s.write_all(&header).await.unwrap();
        s.flush().await.unwrap();
        let mut buf = [0u8; 4];
        let n = s.read(&mut buf).await.unwrap_or(0);
        assert_eq!(n, 0, "server must close the connection");

        // An oversized hello is refused too.
        let mut s = connect_stream(&ep).await.unwrap();
        s.write_all(&u32::try_from(HELLO_MAX + 1).unwrap().to_be_bytes())
            .await
            .unwrap();
        assert_eq!(s.read(&mut buf).await.unwrap_or(0), 0);
    }

    #[tokio::test]
    async fn bad_json_gets_an_error_reply() {
        let (ep, _stop, _task) = server().await;
        let c = Client::connect(&ep, "secret").await.unwrap();
        let mut s = c.stream;
        write_frame(&mut s, &"not a request").await.unwrap();
        let reply: Reply = read_frame(&mut s, IPC_FRAME_MAX).await.unwrap().unwrap();
        assert!(matches!(reply, Err(AppError::Invalid(_))));
    }

    #[tokio::test]
    async fn two_clients_at_once() {
        let (ep, _stop, _task) = server().await;
        let mut a = Client::connect(&ep, "secret").await.unwrap();
        let mut b = Client::connect(&ep, "secret").await.unwrap();
        let req = stats();
        for _ in 0..3 {
            let (ra, rb) = tokio::join!(a.call(&req), b.call(&req));
            assert!(ra.unwrap().is_ok());
            assert!(rb.unwrap().is_ok());
        }
    }

    #[tokio::test]
    async fn second_server_and_missing_server() {
        let (ep, stop, task) = server().await;
        assert!(matches!(bind(&ep).await, Err(IpcError::AlreadyRunning)));
        stop.send(()).unwrap();
        task.await.unwrap();
        assert!(matches!(
            connect_stream(&ep).await,
            Err(IpcError::NotRunning)
        ));
    }

    #[test]
    fn token_file_round_trip() {
        let path = std::env::temp_dir().join(format!("wp-token-{}", std::process::id()));
        write_token(&path, "abc123").unwrap();
        assert_eq!(read_token(&path).unwrap(), "abc123");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_file(&path);
        assert!(matches!(read_token(&path), Err(IpcError::NotRunning)));
        assert!(tokens_match("ab", "ab"));
        assert!(!tokens_match("ab", "ac"));
        assert!(!tokens_match("ab", "abc"));
    }
}
