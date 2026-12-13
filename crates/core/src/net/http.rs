//! Edge: minimal HTTP/1.1 GET with optional TLS.
//!
//! Written for tracker announces: one request per connection
//! (`Connection: close`), no compression (`Accept-Encoding: identity`),
//! `Content-Length`, chunked, or read until close bodies, a body cap, a total
//! timeout, at most [`limits::HTTP_REDIRECTS_MAX`] redirects and never a
//! redirect from HTTPS to HTTP. TLS is rustls with the ring provider and the
//! webpki root store, built here rather than taken from a process default.

use std::fmt;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsConnector;

use super::dial::{self, NetConfig};
use crate::limits;

/// User-Agent header we send.
pub const USER_AGENT: &str = "waypoint/0.1";
/// Largest status line plus headers accepted.
const HEAD_MAX: usize = 32 * 1024;
/// Most header lines accepted.
const HEADERS_MAX: usize = 100;
/// Longest chunk size line.
const CHUNK_LINE_MAX: usize = 1024;
/// Longest URL accepted, ours or from a `Location` header.
const URL_MAX: usize = 8 * 1024;

/// Why a GET failed.
#[derive(Debug)]
pub enum HttpError {
    /// The URL cannot be used; names the problem.
    InvalidUrl(&'static str),
    /// Socket error, including connect failures and TLS errors surfaced by the stream.
    Io(io::Error),
    /// TLS setup failed.
    Tls(String),
    /// The whole exchange took longer than the total timeout.
    Timeout,
    /// The body is larger than the cap.
    TooLarge,
    /// The server's response is not valid HTTP/1.x; names the problem.
    BadResponse(&'static str),
    /// A status that is neither 2xx nor a followed redirect.
    Status(u16),
    /// More than [`limits::HTTP_REDIRECTS_MAX`] redirects.
    TooManyRedirects,
    /// A redirect from HTTPS to plain HTTP, refused.
    InsecureRedirect,
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpError::InvalidUrl(why) => write!(f, "invalid url: {why}"),
            HttpError::Io(e) => write!(f, "io error: {e}"),
            HttpError::Tls(e) => write!(f, "tls error: {e}"),
            HttpError::Timeout => f.write_str("http request timed out"),
            HttpError::TooLarge => f.write_str("http body too large"),
            HttpError::BadResponse(why) => write!(f, "bad http response: {why}"),
            HttpError::Status(code) => write!(f, "http status {code}"),
            HttpError::TooManyRedirects => f.write_str("too many http redirects"),
            HttpError::InsecureRedirect => f.write_str("refused redirect from https to http"),
        }
    }
}

impl std::error::Error for HttpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            HttpError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for HttpError {
    fn from(e: io::Error) -> Self {
        HttpError::Io(e)
    }
}

/// A parsed `http` or `https` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    /// `https` when true.
    pub https: bool,
    /// Host name or IP literal, without IPv6 brackets.
    pub host: String,
    /// Port, defaulted from the scheme.
    pub port: u16,
    /// Path and query, always starting with `/`. Fragment removed.
    pub path_query: String,
}

impl Url {
    fn default_port(&self) -> u16 {
        if self.https { 443 } else { 80 }
    }

    /// Host as it appears in a URL or `Host` header: IPv6 in brackets, port when not default.
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == self.default_port() {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    fn origin(&self) -> String {
        format!(
            "{}://{}",
            if self.https { "https" } else { "http" },
            self.authority()
        )
    }
}

impl fmt::Display for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.origin(), self.path_query)
    }
}

/// Parses an absolute `http://` or `https://` URL. Rejects user info, spaces,
/// control and non ASCII characters, empty hosts and port 0.
pub fn parse_url(url: &str) -> Result<Url, HttpError> {
    if url.len() > URL_MAX {
        return Err(HttpError::InvalidUrl("too long"));
    }
    if url.bytes().any(|b| b <= b' ' || b >= 0x7f) {
        return Err(HttpError::InvalidUrl("bad character"));
    }
    let (scheme, rest) = url
        .split_once("://")
        .ok_or(HttpError::InvalidUrl("no scheme"))?;
    let https = if scheme.eq_ignore_ascii_case("https") {
        true
    } else if scheme.eq_ignore_ascii_case("http") {
        false
    } else {
        return Err(HttpError::InvalidUrl("scheme is not http or https"));
    };
    let rest = rest.split_once('#').map_or(rest, |(r, _)| r);
    let split = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(split);
    if authority.contains('@') {
        return Err(HttpError::InvalidUrl("user info"));
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6
            .split_once(']')
            .ok_or(HttpError::InvalidUrl("ipv6 host"))?;
        h.parse::<std::net::Ipv6Addr>()
            .map_err(|_| HttpError::InvalidUrl("ipv6 host"))?;
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':').ok_or(HttpError::InvalidUrl("port"))?),
        };
        (h, port)
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    if host.is_empty() {
        return Err(HttpError::InvalidUrl("empty host"));
    }
    if !host.contains(':')
        && !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
    {
        return Err(HttpError::InvalidUrl("host"));
    }
    let port = match port {
        None => {
            if https {
                443
            } else {
                80
            }
        }
        Some(p) => match p.parse::<u16>() {
            Ok(n) if n != 0 => n,
            _ => return Err(HttpError::InvalidUrl("port")),
        },
    };
    let path_query = if tail.starts_with('/') {
        tail.to_string()
    } else {
        format!("/{tail}")
    };
    Ok(Url {
        https,
        host: host.to_string(),
        port,
        path_query,
    })
}

/// Resolves a `Location` header against the URL that returned it.
pub fn resolve_location(base: &Url, location: &str) -> Result<Url, HttpError> {
    let loc = location.trim();
    let lower = loc.get(..8).unwrap_or(loc).to_ascii_lowercase();
    let absolute = if lower.starts_with("http://") || lower.starts_with("https://") {
        loc.to_string()
    } else if let Some(rest) = loc.strip_prefix("//") {
        format!("{}://{rest}", if base.https { "https" } else { "http" })
    } else if loc.starts_with('/') {
        format!("{}{loc}", base.origin())
    } else {
        let path = base
            .path_query
            .split_once('?')
            .map_or(base.path_query.as_str(), |(p, _)| p);
        let dir = path.rfind('/').and_then(|i| path.get(..=i)).unwrap_or("/");
        format!("{}{dir}{loc}", base.origin())
    };
    parse_url(&absolute)
}

/// GET `url` with the default total timeout ([`limits::TRACKER_TIMEOUT`]).
pub async fn get(url: &str, cfg: &NetConfig, max_body: usize) -> Result<Vec<u8>, HttpError> {
    get_with_timeout(url, cfg, max_body, limits::TRACKER_TIMEOUT).await
}

/// GET `url`, following redirects, with `total` as the limit for the whole exchange.
pub async fn get_with_timeout(
    url: &str,
    cfg: &NetConfig,
    max_body: usize,
    total: Duration,
) -> Result<Vec<u8>, HttpError> {
    let mut current = parse_url(url)?;
    tokio::time::timeout(total, async {
        let mut redirects = 0usize;
        loop {
            match fetch_once(&current, cfg, max_body).await? {
                Outcome::Body(body) => return Ok(body),
                Outcome::Redirect(location) => {
                    if redirects >= limits::HTTP_REDIRECTS_MAX {
                        return Err(HttpError::TooManyRedirects);
                    }
                    redirects += 1;
                    let next = resolve_location(&current, &location)?;
                    if current.https && !next.https {
                        return Err(HttpError::InsecureRedirect);
                    }
                    current = next;
                }
            }
        }
    })
    .await
    .map_err(|_| HttpError::Timeout)?
}

enum Outcome {
    Body(Vec<u8>),
    Redirect(String),
}

async fn fetch_once(url: &Url, cfg: &NetConfig, max_body: usize) -> Result<Outcome, HttpError> {
    let tcp = match url.host.parse::<IpAddr>() {
        Ok(ip) => dial::tcp(std::net::SocketAddr::new(ip, url.port), cfg).await?,
        Err(_) => dial::tcp_host(&url.host, url.port, cfg).await?,
    };
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {USER_AGENT}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        url.path_query,
        url.authority()
    );
    if url.https {
        let name = ServerName::try_from(url.host.clone())
            .map_err(|_| HttpError::InvalidUrl("tls server name"))?;
        let tls = TlsConnector::from(tls_config()?).connect(name, tcp).await?;
        exchange(tls, request.as_bytes(), max_body).await
    } else {
        exchange(tcp, request.as_bytes(), max_body).await
    }
}

// rustls 0.23.48 deprecated the ring `default_provider` because ring has no
// post-quantum key exchange. ring is the approved provider (no aws-lc), so
// classical key exchange it is, until the TLS stack is revisited.
#[allow(deprecated)]
fn tls_config() -> Result<Arc<ClientConfig>, HttpError> {
    static CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map(|b| Arc::new(b.with_root_certificates(roots).with_no_client_auth()))
                .map_err(|e| e.to_string())
        })
        .clone()
        .map_err(HttpError::Tls)
}

/// Sends the request and reads one response from any byte stream.
async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    request: &[u8],
    max_body: usize,
) -> Result<Outcome, HttpError> {
    stream.write_all(request).await?;
    stream.flush().await?;
    let mut r = Reader::new(stream);
    let head = loop {
        let head = r.read_head().await?;
        // Skip interim responses such as 100 Continue.
        if !(100..200).contains(&head.status) {
            break head;
        }
    };
    if matches!(head.status, 301 | 302 | 303 | 307 | 308) {
        let location = head
            .location
            .ok_or(HttpError::BadResponse("redirect without location"))?;
        return Ok(Outcome::Redirect(location));
    }
    if !(200..300).contains(&head.status) {
        return Err(HttpError::Status(head.status));
    }
    if head.status == 204 {
        return Ok(Outcome::Body(Vec::new()));
    }
    let body = if head.chunked {
        r.read_chunked(max_body).await?
    } else if let Some(len) = head.content_length {
        if len > max_body {
            return Err(HttpError::TooLarge);
        }
        r.read_exact_body(len).await?
    } else {
        r.read_to_close(max_body).await?
    };
    Ok(Outcome::Body(body))
}

struct Head {
    status: u16,
    content_length: Option<usize>,
    chunked: bool,
    location: Option<String>,
}

/// Buffered reader over the response stream.
struct Reader<S> {
    stream: S,
    buf: Vec<u8>,
    start: usize,
    eof: bool,
}

impl<S: AsyncRead + Unpin> Reader<S> {
    fn new(stream: S) -> Self {
        Self {
            stream,
            buf: Vec::with_capacity(8 * 1024),
            start: 0,
            eof: false,
        }
    }

    fn unread(&self) -> &[u8] {
        self.buf.get(self.start..).unwrap_or_default()
    }

    /// Reads more bytes. Returns false at end of stream. A TLS peer that closes
    /// without `close_notify` counts as end of stream; truncation is still caught
    /// by length and chunk checks.
    async fn fill(&mut self) -> Result<bool, HttpError> {
        if self.eof {
            return Ok(false);
        }
        if self.start > 0 {
            self.buf.drain(..self.start);
            self.start = 0;
        }
        let mut tmp = [0u8; 8 * 1024];
        let n = match self.stream.read(&mut tmp).await {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => 0,
            Err(e) => return Err(e.into()),
        };
        if n == 0 {
            self.eof = true;
            return Ok(false);
        }
        self.buf.extend_from_slice(tmp.get(..n).unwrap_or_default());
        Ok(true)
    }

    /// One line without its `\r\n` (a bare `\n` is accepted).
    async fn read_line(&mut self, max: usize) -> Result<Vec<u8>, HttpError> {
        loop {
            if let Some(i) = self.unread().iter().position(|&b| b == b'\n') {
                let mut line = self.unread().get(..i).unwrap_or_default().to_vec();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                self.start += i + 1;
                return Ok(line);
            }
            if self.unread().len() > max {
                return Err(HttpError::BadResponse("line too long"));
            }
            if !self.fill().await? {
                return Err(HttpError::BadResponse("truncated"));
            }
        }
    }

    async fn read_head(&mut self) -> Result<Head, HttpError> {
        let status_line = self.read_line(HEAD_MAX).await?;
        let mut used = status_line.len();
        let status = parse_status_line(&status_line)?;
        let mut head = Head {
            status,
            content_length: None,
            chunked: false,
            location: None,
        };
        for _ in 0..=HEADERS_MAX {
            let line = self.read_line(HEAD_MAX).await?;
            used += line.len() + 2;
            if used > HEAD_MAX {
                return Err(HttpError::BadResponse("headers too large"));
            }
            if line.is_empty() {
                return Ok(head);
            }
            let text = std::str::from_utf8(&line).map_err(|_| HttpError::BadResponse("header"))?;
            let (name, value) = text
                .split_once(':')
                .ok_or(HttpError::BadResponse("header"))?;
            let value = value.trim();
            if name.eq_ignore_ascii_case("content-length") {
                let len = value
                    .parse::<usize>()
                    .map_err(|_| HttpError::BadResponse("content-length"))?;
                if head.content_length.is_some_and(|old| old != len) {
                    return Err(HttpError::BadResponse("content-length"));
                }
                head.content_length = Some(len);
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                let last = value.rsplit(',').next().unwrap_or_default().trim();
                if last.eq_ignore_ascii_case("chunked") {
                    head.chunked = true;
                } else if !last.eq_ignore_ascii_case("identity") {
                    return Err(HttpError::BadResponse("transfer-encoding"));
                }
            } else if name.eq_ignore_ascii_case("content-encoding") {
                if !value.eq_ignore_ascii_case("identity") {
                    return Err(HttpError::BadResponse("content-encoding"));
                }
            } else if name.eq_ignore_ascii_case("location") {
                head.location = Some(value.to_string());
            }
        }
        Err(HttpError::BadResponse("too many headers"))
    }

    async fn read_exact_body(&mut self, len: usize) -> Result<Vec<u8>, HttpError> {
        while self.unread().len() < len {
            if !self.fill().await? {
                return Err(HttpError::BadResponse("body shorter than content-length"));
            }
        }
        let body = self.unread().get(..len).unwrap_or_default().to_vec();
        self.start += len;
        Ok(body)
    }

    async fn read_to_close(&mut self, max: usize) -> Result<Vec<u8>, HttpError> {
        loop {
            if self.unread().len() > max {
                return Err(HttpError::TooLarge);
            }
            if !self.fill().await? {
                return Ok(self.unread().to_vec());
            }
        }
    }

    async fn read_chunked(&mut self, max: usize) -> Result<Vec<u8>, HttpError> {
        let mut body = Vec::new();
        loop {
            let line = self.read_line(CHUNK_LINE_MAX).await?;
            let size = parse_chunk_size(&line)?;
            if size == 0 {
                // Trailer section ends with an empty line.
                let mut trailer = 0usize;
                loop {
                    let t = self.read_line(HEAD_MAX).await?;
                    trailer += t.len() + 2;
                    if trailer > HEAD_MAX {
                        return Err(HttpError::BadResponse("trailer too large"));
                    }
                    if t.is_empty() {
                        return Ok(body);
                    }
                }
            }
            let total = body.len().checked_add(size).ok_or(HttpError::TooLarge)?;
            if total > max {
                return Err(HttpError::TooLarge);
            }
            body.extend_from_slice(&self.read_exact_body(size).await?);
            if !self.read_line(2).await?.is_empty() {
                return Err(HttpError::BadResponse("chunk"));
            }
        }
    }
}

fn parse_status_line(line: &[u8]) -> Result<u16, HttpError> {
    let text = std::str::from_utf8(line).map_err(|_| HttpError::BadResponse("status line"))?;
    let mut parts = text.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(HttpError::BadResponse("status line"));
    }
    let code = parts.next().unwrap_or_default();
    if code.len() != 3 {
        return Err(HttpError::BadResponse("status code"));
    }
    code.parse::<u16>()
        .ok()
        .filter(|c| (100..600).contains(c))
        .ok_or(HttpError::BadResponse("status code"))
}

fn parse_chunk_size(line: &[u8]) -> Result<usize, HttpError> {
    let text = std::str::from_utf8(line).map_err(|_| HttpError::BadResponse("chunk size"))?;
    let hex = text.split(';').next().unwrap_or_default().trim();
    if hex.is_empty() || hex.len() > 16 {
        return Err(HttpError::BadResponse("chunk size"));
    }
    usize::from_str_radix(hex, 16).map_err(|_| HttpError::BadResponse("chunk size"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::Rng;

    fn u(s: &str) -> Url {
        parse_url(s).unwrap()
    }

    #[test]
    fn parses_urls() {
        assert_eq!(
            u("http://Tracker.example/announce?a=1#frag"),
            Url {
                https: false,
                host: "Tracker.example".into(),
                port: 80,
                path_query: "/announce?a=1".into()
            }
        );
        let v6 = u("HTTPS://[2001:db8::1]:8443?x");
        assert!(v6.https);
        assert_eq!(v6.host, "2001:db8::1");
        assert_eq!(v6.port, 8443);
        assert_eq!(v6.path_query, "/?x");
        assert_eq!(v6.authority(), "[2001:db8::1]:8443");
        assert_eq!(u("https://h:443").authority(), "h");
        assert_eq!(u("http://h:8080/a").to_string(), "http://h:8080/a");
        for bad in [
            "ftp://h/",
            "http://",
            "http:///a",
            "http://h:0/",
            "http://h:99999/",
            "http://u:p@h/",
            "http://h/a b",
            "http://h/\r\nX: y",
            "http://[::1/",
            "http://[zz]/",
            "http://h\u{e9}/",
            "h/a",
        ] {
            assert!(parse_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn resolves_locations() {
        let base = u("https://t.example:8443/dir/announce?x=1");
        assert_eq!(
            resolve_location(&base, "/other?y").unwrap().to_string(),
            "https://t.example:8443/other?y"
        );
        assert_eq!(
            resolve_location(&base, "next?z").unwrap().to_string(),
            "https://t.example:8443/dir/next?z"
        );
        assert_eq!(
            resolve_location(&base, "//cdn.example/a")
                .unwrap()
                .to_string(),
            "https://cdn.example/a"
        );
        assert_eq!(
            resolve_location(&base, "HTTP://plain/a")
                .unwrap()
                .to_string(),
            "http://plain/a"
        );
    }

    #[test]
    fn status_and_chunk_lines() {
        assert_eq!(parse_status_line(b"HTTP/1.1 200 OK").unwrap(), 200);
        assert_eq!(parse_status_line(b"HTTP/1.0 302").unwrap(), 302);
        assert!(parse_status_line(b"HTTP/2 200 OK").is_err());
        assert!(parse_status_line(b"HTTP/1.1 2000 OK").is_err());
        assert_eq!(parse_chunk_size(b"1a;ext=1").unwrap(), 26);
        assert!(parse_chunk_size(b"").is_err());
        assert!(parse_chunk_size(b"fffffffffffffffff").is_err());
    }

    async fn run(response: &[u8], max: usize) -> Result<Outcome, HttpError> {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let response = response.to_vec();
        let task = tokio::spawn(async move {
            let mut req = vec![0u8; 1024];
            let _ = server.read(&mut req).await;
            let _ = server.write_all(&response).await;
        });
        let out = exchange(client, b"GET / HTTP/1.1\r\n\r\n", max).await;
        task.await.unwrap();
        out
    }

    fn body(o: Result<Outcome, HttpError>) -> Vec<u8> {
        match o.unwrap() {
            Outcome::Body(b) => b,
            Outcome::Redirect(_) => panic!("redirect"),
        }
    }

    #[tokio::test]
    async fn reads_bodies() {
        assert_eq!(
            body(
                run(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloEXTRA",
                    100
                )
                .await
            ),
            b"hello"
        );
        assert_eq!(
            body(
                run(
                    b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;x\r\nabc\r\n2\r\nde\r\n0\r\nX-T: 1\r\n\r\n",
                    100
                )
                .await
            ),
            b"abcde"
        );
        assert_eq!(
            body(run(b"HTTP/1.0 200 OK\n\nuntil close", 100).await),
            b"until close"
        );
        assert!(matches!(
            run(b"HTTP/1.1 200 OK\r\nContent-Length: 101\r\n\r\n", 100).await,
            Err(HttpError::TooLarge)
        ));
        assert!(matches!(
            run(b"HTTP/1.1 200 OK\r\n\r\n", 0).await.map(|_| ()),
            Ok(())
        ));
        assert!(matches!(
            run(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n65\r\n",
                100
            )
            .await,
            Err(HttpError::TooLarge)
        ));
        assert!(matches!(
            run(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort", 100).await,
            Err(HttpError::BadResponse(_))
        ));
        assert!(matches!(
            run(b"HTTP/1.1 404 Not Found\r\n\r\n", 100).await,
            Err(HttpError::Status(404))
        ));
        assert!(matches!(
            run(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n", 100).await,
            Err(HttpError::BadResponse("content-encoding"))
        ));
        assert!(matches!(
            run(b"HTTP/1.1 302 Found\r\nLocation: /x\r\n\r\n", 100).await,
            Ok(Outcome::Redirect(l)) if l == "/x"
        ));
    }

    #[tokio::test]
    async fn random_responses_never_panic() {
        let mut rng = Rng::new(0x4777);
        for i in 0..300 {
            let len = rng.below(300) as usize;
            let mut resp = if i % 2 == 0 {
                b"HTTP/1.1 200 OK\r\n".to_vec()
            } else {
                Vec::new()
            };
            resp.extend(rng.bytes(len));
            let _ = run(&resp, 64).await;
        }
    }
}
