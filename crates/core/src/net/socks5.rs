//! Edge: SOCKS5 client (RFC 1928) with username and password auth (RFC 1929)
//! for outbound TCP through a proxy.
//!
//! The byte building and parsing at the top are small pure functions. The async
//! handshake at the bottom drives them over a stream. Hostnames are sent to the
//! proxy unresolved (address type 3), so DNS happens at the proxy and never
//! leaks from this machine. Only the CONNECT command is used: UDP ASSOCIATE is
//! rarely supported, so UDP is switched off while a proxy is set (see
//! `net::dial`).

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// SOCKS protocol version byte.
pub const VERSION: u8 = 5;
/// Username and password sub negotiation version byte (RFC 1929).
pub const AUTH_VERSION: u8 = 1;
/// Method: no authentication required.
pub const METHOD_NONE: u8 = 0x00;
/// Method: username and password (RFC 1929).
pub const METHOD_USER_PASS: u8 = 0x02;
/// Method selection reply: none of the offered methods is acceptable.
pub const METHOD_NO_ACCEPTABLE: u8 = 0xFF;
/// Command: CONNECT.
pub const CMD_CONNECT: u8 = 0x01;
/// Address type: IPv4.
pub const ATYP_IPV4: u8 = 0x01;
/// Address type: fully qualified domain name.
pub const ATYP_DOMAIN: u8 = 0x03;
/// Address type: IPv6.
pub const ATYP_IPV6: u8 = 0x04;
/// Port used when a proxy URL names none.
pub const DEFAULT_PORT: u16 = 1080;
/// Longest username, password or domain name the protocol can carry.
const FIELD_MAX: usize = 255;
/// Longest possible CONNECT reply: header, length byte, 255 byte name, port.
pub const REPLY_MAX: usize = 4 + 1 + FIELD_MAX + 2;

// errors

/// A failure code from the proxy's CONNECT reply (REP field, RFC 1928 section 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyError {
    /// X'01' general SOCKS server failure.
    GeneralFailure,
    /// X'02' connection not allowed by ruleset.
    NotAllowed,
    /// X'03' network unreachable.
    NetworkUnreachable,
    /// X'04' host unreachable.
    HostUnreachable,
    /// X'05' connection refused.
    ConnectionRefused,
    /// X'06' TTL expired.
    TtlExpired,
    /// X'07' command not supported.
    CommandNotSupported,
    /// X'08' address type not supported.
    AddressTypeNotSupported,
    /// X'09' to X'FF' unassigned.
    Unassigned(u8),
}

impl ReplyError {
    /// Maps a REP byte to its error; `None` for X'00' (succeeded).
    pub fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            0x00 => return None,
            0x01 => Self::GeneralFailure,
            0x02 => Self::NotAllowed,
            0x03 => Self::NetworkUnreachable,
            0x04 => Self::HostUnreachable,
            0x05 => Self::ConnectionRefused,
            0x06 => Self::TtlExpired,
            0x07 => Self::CommandNotSupported,
            0x08 => Self::AddressTypeNotSupported,
            other => Self::Unassigned(other),
        })
    }

    /// The REP byte.
    pub fn code(self) -> u8 {
        match self {
            Self::GeneralFailure => 0x01,
            Self::NotAllowed => 0x02,
            Self::NetworkUnreachable => 0x03,
            Self::HostUnreachable => 0x04,
            Self::ConnectionRefused => 0x05,
            Self::TtlExpired => 0x06,
            Self::CommandNotSupported => 0x07,
            Self::AddressTypeNotSupported => 0x08,
            Self::Unassigned(c) => c,
        }
    }

    /// The closest `io::ErrorKind`, so callers can treat a proxied failure like a direct one.
    pub fn io_kind(self) -> io::ErrorKind {
        match self {
            Self::NotAllowed => io::ErrorKind::PermissionDenied,
            Self::NetworkUnreachable => io::ErrorKind::NetworkUnreachable,
            Self::HostUnreachable => io::ErrorKind::HostUnreachable,
            Self::ConnectionRefused => io::ErrorKind::ConnectionRefused,
            Self::TtlExpired => io::ErrorKind::TimedOut,
            Self::CommandNotSupported | Self::AddressTypeNotSupported => io::ErrorKind::Unsupported,
            Self::GeneralFailure | Self::Unassigned(_) => io::ErrorKind::Other,
        }
    }
}

impl fmt::Display for ReplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GeneralFailure => f.write_str("general SOCKS server failure"),
            Self::NotAllowed => f.write_str("connection not allowed by the proxy's ruleset"),
            Self::NetworkUnreachable => f.write_str("network unreachable"),
            Self::HostUnreachable => f.write_str("host unreachable"),
            Self::ConnectionRefused => f.write_str("connection refused by the destination"),
            Self::TtlExpired => f.write_str("TTL expired"),
            Self::CommandNotSupported => f.write_str("command not supported by the proxy"),
            Self::AddressTypeNotSupported => f.write_str("address type not supported by the proxy"),
            Self::Unassigned(c) => write!(f, "unassigned reply code {c:#04x}"),
        }
    }
}

/// Everything that can go wrong building, parsing or negotiating SOCKS5.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Socks5Error {
    /// The proxy answered with a SOCKS version other than 5.
    BadVersion(u8),
    /// The auth sub negotiation reply had a version other than 1.
    BadAuthVersion(u8),
    /// The proxy accepts none of the offered methods (X'FF').
    NoAcceptableMethod {
        /// Whether username and password were offered.
        offered_auth: bool,
    },
    /// The proxy picked a method that was not offered.
    UnexpectedMethod(u8),
    /// The proxy rejected the username or password.
    AuthFailed,
    /// The CONNECT reply carried a failure code.
    Rejected(ReplyError),
    /// The reply used an unknown address type.
    BadAddressType(u8),
    /// A domain name of length zero.
    EmptyDomain,
    /// An empty username.
    EmptyUsername,
    /// A field longer than 255 bytes.
    FieldTooLong(&'static str),
    /// A proxy URL that does not parse.
    InvalidProxyUrl(&'static str),
}

impl fmt::Display for Socks5Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadVersion(v) => write!(f, "proxy is not SOCKS5 (version byte {v})"),
            Self::BadAuthVersion(v) => write!(f, "bad SOCKS5 auth reply version {v}"),
            Self::NoAcceptableMethod { offered_auth: true } => {
                f.write_str("SOCKS5 proxy accepts none of the offered auth methods")
            }
            Self::NoAcceptableMethod { offered_auth: false } => f.write_str(
                "SOCKS5 proxy accepts none of the offered auth methods (it may need a username and password)",
            ),
            Self::UnexpectedMethod(m) => {
                write!(f, "SOCKS5 proxy chose auth method {m:#04x}, which was not offered")
            }
            Self::AuthFailed => f.write_str("SOCKS5 proxy rejected the username or password"),
            Self::Rejected(r) => write!(f, "SOCKS5 proxy could not connect: {r}"),
            Self::BadAddressType(t) => write!(f, "SOCKS5 reply has unknown address type {t}"),
            Self::EmptyDomain => f.write_str("SOCKS5 domain name is empty"),
            Self::EmptyUsername => f.write_str("SOCKS5 username is empty"),
            Self::FieldTooLong(what) => write!(f, "SOCKS5 {what} is longer than 255 bytes"),
            Self::InvalidProxyUrl(why) => write!(f, "invalid proxy URL: {why}"),
        }
    }
}

impl std::error::Error for Socks5Error {}

impl From<Socks5Error> for io::Error {
    fn from(e: Socks5Error) -> Self {
        let kind = match &e {
            Socks5Error::Rejected(r) => r.io_kind(),
            Socks5Error::AuthFailed | Socks5Error::NoAcceptableMethod { .. } => {
                io::ErrorKind::PermissionDenied
            }
            Socks5Error::EmptyDomain
            | Socks5Error::EmptyUsername
            | Socks5Error::FieldTooLong(_)
            | Socks5Error::InvalidProxyUrl(_) => io::ErrorKind::InvalidInput,
            _ => io::ErrorKind::InvalidData,
        };
        io::Error::new(kind, e)
    }
}

// addresses

/// Where the proxy should connect: an IP address, or a hostname it resolves itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    /// IPv4 or IPv6 address and port.
    Ip(SocketAddr),
    /// Hostname (sent unresolved) and port.
    Domain(String, u16),
}

impl TargetAddr {
    /// IP literals (brackets allowed around IPv6) become `Ip`, anything else `Domain`.
    pub fn from_host(host: &str, port: u16) -> Self {
        let bare = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        match bare.parse::<IpAddr>() {
            Ok(ip) => Self::Ip(SocketAddr::new(ip, port)),
            Err(_) => Self::Domain(bare.to_string(), port),
        }
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(a) => write!(f, "{a}"),
            Self::Domain(h, p) => write!(f, "{h}:{p}"),
        }
    }
}

// pure encoding and parsing

/// Method selection message: version, method count, methods. Offers no auth,
/// plus username and password when credentials are set.
pub fn greeting(with_auth: bool) -> Vec<u8> {
    if with_auth {
        vec![VERSION, 2, METHOD_NONE, METHOD_USER_PASS]
    } else {
        vec![VERSION, 1, METHOD_NONE]
    }
}

/// Parses the two byte method selection reply and returns the chosen method,
/// which is always one that was offered.
pub fn parse_method_selection(reply: [u8; 2], offered_auth: bool) -> Result<u8, Socks5Error> {
    let [ver, method] = reply;
    if ver != VERSION {
        return Err(Socks5Error::BadVersion(ver));
    }
    match method {
        METHOD_NONE => Ok(METHOD_NONE),
        METHOD_USER_PASS if offered_auth => Ok(METHOD_USER_PASS),
        METHOD_NO_ACCEPTABLE => Err(Socks5Error::NoAcceptableMethod { offered_auth }),
        other => Err(Socks5Error::UnexpectedMethod(other)),
    }
}

/// RFC 1929 request: version 1, ULEN, UNAME, PLEN, PASSWD. The username must be
/// 1 to 255 bytes, the password 0 to 255 bytes.
pub fn auth_request(username: &str, password: &str) -> Result<Vec<u8>, Socks5Error> {
    let u = username.as_bytes();
    let p = password.as_bytes();
    if u.is_empty() {
        return Err(Socks5Error::EmptyUsername);
    }
    let ulen = u8::try_from(u.len()).map_err(|_| Socks5Error::FieldTooLong("username"))?;
    let plen = u8::try_from(p.len()).map_err(|_| Socks5Error::FieldTooLong("password"))?;
    let mut out = Vec::with_capacity(3 + u.len() + p.len());
    out.push(AUTH_VERSION);
    out.push(ulen);
    out.extend_from_slice(u);
    out.push(plen);
    out.extend_from_slice(p);
    Ok(out)
}

/// Parses the two byte RFC 1929 reply: version 1, status 0 for success.
pub fn parse_auth_reply(reply: [u8; 2]) -> Result<(), Socks5Error> {
    let [ver, status] = reply;
    if ver != AUTH_VERSION {
        return Err(Socks5Error::BadAuthVersion(ver));
    }
    if status != 0 {
        return Err(Socks5Error::AuthFailed);
    }
    Ok(())
}

/// CONNECT request: VER CMD RSV ATYP DST.ADDR DST.PORT. Domains go out as
/// address type 3, unresolved.
pub fn connect_request(target: &TargetAddr) -> Result<Vec<u8>, Socks5Error> {
    let mut out = Vec::with_capacity(7 + FIELD_MAX);
    out.extend_from_slice(&[VERSION, CMD_CONNECT, 0x00]);
    let port = match target {
        TargetAddr::Ip(SocketAddr::V4(a)) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&a.ip().octets());
            a.port()
        }
        TargetAddr::Ip(SocketAddr::V6(a)) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&a.ip().octets());
            a.port()
        }
        TargetAddr::Domain(host, port) => {
            let h = host.as_bytes();
            if h.is_empty() {
                return Err(Socks5Error::EmptyDomain);
            }
            let len =
                u8::try_from(h.len()).map_err(|_| Socks5Error::FieldTooLong("domain name"))?;
            out.push(ATYP_DOMAIN);
            out.push(len);
            out.extend_from_slice(h);
            *port
        }
    };
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

/// Progress of parsing a CONNECT reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// At least this many bytes in total are needed before parsing can go on.
    NeedMore(usize),
    /// The reply succeeded. `bound` is BND.ADDR and BND.PORT, `len` the bytes used.
    Done {
        /// The address the proxy bound for this connection.
        bound: TargetAddr,
        /// Length of the reply in bytes.
        len: usize,
    },
}

/// Parses a CONNECT reply incrementally. The version and REP code are checked
/// as soon as two bytes are present, so a failure is reported even if the proxy
/// closes early. `NeedMore(n)` always asks for more than `buf.len()` bytes and
/// never more than [`REPLY_MAX`], so a caller that reads exactly that many never
/// reads past the reply into tunnelled data.
pub fn parse_reply(buf: &[u8]) -> Result<Reply, Socks5Error> {
    let (Some(&ver), Some(&rep)) = (buf.first(), buf.get(1)) else {
        return Ok(Reply::NeedMore(2));
    };
    if ver != VERSION {
        return Err(Socks5Error::BadVersion(ver));
    }
    if let Some(e) = ReplyError::from_code(rep) {
        return Err(Socks5Error::Rejected(e));
    }
    // RSV at index 2 is ignored, as RFC 1928 leaves it unchecked.
    let (Some(&atyp), Some(&first)) = (buf.get(3), buf.get(4)) else {
        return Ok(Reply::NeedMore(5));
    };
    let addr_len = match atyp {
        ATYP_IPV4 => 4,
        ATYP_IPV6 => 16,
        ATYP_DOMAIN if first == 0 => return Err(Socks5Error::EmptyDomain),
        ATYP_DOMAIN => 1 + usize::from(first),
        other => return Err(Socks5Error::BadAddressType(other)),
    };
    let total = 4 + addr_len + 2;
    let Some(body) = buf.get(4..total) else {
        return Ok(Reply::NeedMore(total));
    };
    let (addr, port) = body.split_at(addr_len);
    let port = match port {
        [hi, lo] => u16::from_be_bytes([*hi, *lo]),
        _ => return Ok(Reply::NeedMore(total)),
    };
    let bound = match (atyp, addr) {
        (ATYP_IPV4, &[a, b, c, d]) => {
            TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), port))
        }
        (ATYP_IPV6, bytes) => {
            let octets: [u8; 16] = bytes
                .try_into()
                .map_err(|_| Socks5Error::BadAddressType(atyp))?;
            TargetAddr::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        (_, bytes) => {
            let name = bytes.get(1..).unwrap_or_default();
            TargetAddr::Domain(String::from_utf8_lossy(name).into_owned(), port)
        }
    };
    Ok(Reply::Done { bound, len: total })
}

// proxy config

/// A SOCKS5 proxy: host (name or IP, no brackets), port and optional credentials.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ProxyConfig {
    /// Proxy host name or IP address.
    pub host: String,
    /// Proxy port.
    pub port: u16,
    /// RFC 1929 username; `None` means no authentication.
    pub username: Option<String>,
    /// RFC 1929 password; `None` with a username sends an empty password.
    pub password: Option<String>,
}

impl ProxyConfig {
    /// Parses `socks5://[user[:pass]@]host[:port][/]`. `socks5h://` is accepted
    /// as a synonym (hostnames always go to the proxy unresolved). User and
    /// password are percent decoded. IPv6 hosts need brackets. Port defaults to 1080.
    pub fn parse(url: &str) -> Result<Self, Socks5Error> {
        let bad = Socks5Error::InvalidProxyUrl;
        let (scheme, rest) = url.split_once("://").ok_or(bad("missing socks5://"))?;
        if !scheme.eq_ignore_ascii_case("socks5") && !scheme.eq_ignore_ascii_case("socks5h") {
            return Err(bad("scheme must be socks5"));
        }
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        if rest.contains(['/', '?', '#']) {
            return Err(bad("no path, query or fragment allowed"));
        }
        let (userinfo, hostport) = match rest.rsplit_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, rest),
        };
        let (username, password) = match userinfo {
            None => (None, None),
            Some(info) => {
                let (u, p) = match info.split_once(':') {
                    Some((u, p)) => (u, Some(p)),
                    None => (info, None),
                };
                let u = percent_decode(u)?;
                if u.is_empty() {
                    return Err(Socks5Error::EmptyUsername);
                }
                if u.len() > FIELD_MAX {
                    return Err(Socks5Error::FieldTooLong("username"));
                }
                let p = p.map(percent_decode).transpose()?;
                if p.as_ref().is_some_and(|p| p.len() > FIELD_MAX) {
                    return Err(Socks5Error::FieldTooLong("password"));
                }
                (Some(u), p)
            }
        };
        let (host, port) = if let Some(after) = hostport.strip_prefix('[') {
            let (h, tail) = after.split_once(']').ok_or(bad("unclosed '['"))?;
            if h.parse::<Ipv6Addr>().is_err() {
                return Err(bad("bracketed host must be an IPv6 address"));
            }
            let port = match tail {
                "" => None,
                t => Some(t.strip_prefix(':').ok_or(bad("junk after ']'"))?),
            };
            (h, port)
        } else {
            match hostport.split_once(':') {
                Some((h, p)) if !p.contains(':') => (h, Some(p)),
                Some(_) => return Err(bad("IPv6 hosts need brackets")),
                None => (hostport, None),
            }
        };
        if host.is_empty() {
            return Err(bad("missing host"));
        }
        if host.len() > FIELD_MAX || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(bad("invalid host"));
        }
        let port = match port {
            None => DEFAULT_PORT,
            Some(p) => match p.parse::<u16>() {
                Ok(n) if n != 0 && p.bytes().all(|b| b.is_ascii_digit()) => n,
                _ => return Err(bad("invalid port")),
            },
        };
        Ok(Self {
            host: host.to_string(),
            port,
            username,
            password,
        })
    }

    /// Username and password to send, if any.
    pub fn credentials(&self) -> Option<(&str, &str)> {
        self.username
            .as_deref()
            .map(|u| (u, self.password.as_deref().unwrap_or("")))
    }
}

impl FromStr for ProxyConfig {
    type Err = Socks5Error;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Redacted: the password is never printed.
impl fmt::Display for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("socks5://")?;
        if let Some(u) = &self.username {
            f.write_str(u)?;
            if self.password.is_some() {
                f.write_str(":***")?;
            }
            f.write_str("@")?;
        }
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

/// Same as Display, so the password never ends up in logs.
impl fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProxyConfig({self})")
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes `%XX` escapes; the result must be UTF-8.
fn percent_decode(s: &str) -> Result<String, Socks5Error> {
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let hi = bytes.next().and_then(hex_val);
            let lo = bytes.next().and_then(hex_val);
            match (hi, lo) {
                (Some(h), Some(l)) => out.push(h << 4 | l),
                _ => return Err(Socks5Error::InvalidProxyUrl("bad percent escape")),
            }
        } else {
            out.push(b);
        }
    }
    String::from_utf8(out).map_err(|_| Socks5Error::InvalidProxyUrl("credentials are not UTF-8"))
}

// async handshake

/// Runs the SOCKS5 handshake on an open connection to the proxy and asks it to
/// CONNECT to `target`. On success the stream is a tunnel to the target and the
/// proxy's bound address is returned. Reads exactly the reply, never beyond it.
/// No timeout here: the caller wraps it (see `net::dial`).
pub async fn handshake<S>(
    stream: &mut S,
    target: &TargetAddr,
    credentials: Option<(&str, &str)>,
) -> io::Result<TargetAddr>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Build everything first so bad input fails before any byte is sent.
    let request = connect_request(target)?;
    let auth = credentials.map(|(u, p)| auth_request(u, p)).transpose()?;

    stream.write_all(&greeting(auth.is_some())).await?;
    let mut two = [0u8; 2];
    stream.read_exact(&mut two).await?;
    let method = parse_method_selection(two, auth.is_some())?;
    if method == METHOD_USER_PASS
        && let Some(auth) = &auth
    {
        stream.write_all(auth).await?;
        stream.read_exact(&mut two).await?;
        parse_auth_reply(two)?;
    }

    stream.write_all(&request).await?;
    stream.flush().await?;
    let mut buf = Vec::with_capacity(REPLY_MAX);
    loop {
        match parse_reply(&buf)? {
            Reply::Done { bound, .. } => return Ok(bound),
            Reply::NeedMore(n) => {
                let have = buf.len();
                buf.resize(n, 0);
                match buf.get_mut(have..) {
                    Some(tail) if !tail.is_empty() => {
                        stream.read_exact(tail).await?;
                    }
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "SOCKS5 reply parser made no progress",
                        ));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::Rng;

    fn v4(s: &str) -> TargetAddr {
        TargetAddr::Ip(s.parse().unwrap())
    }

    #[test]
    fn greeting_bytes() {
        assert_eq!(greeting(false), [0x05, 0x01, 0x00]);
        assert_eq!(greeting(true), [0x05, 0x02, 0x00, 0x02]);
    }

    #[test]
    fn method_selection() {
        assert_eq!(parse_method_selection([5, 0], false), Ok(METHOD_NONE));
        assert_eq!(parse_method_selection([5, 0], true), Ok(METHOD_NONE));
        assert_eq!(parse_method_selection([5, 2], true), Ok(METHOD_USER_PASS));
        assert_eq!(
            parse_method_selection([5, 2], false),
            Err(Socks5Error::UnexpectedMethod(2))
        );
        assert_eq!(
            parse_method_selection([5, 0xFF], false),
            Err(Socks5Error::NoAcceptableMethod {
                offered_auth: false
            })
        );
        assert_eq!(
            parse_method_selection([5, 1], true),
            Err(Socks5Error::UnexpectedMethod(1))
        );
        assert_eq!(
            parse_method_selection([4, 0], false),
            Err(Socks5Error::BadVersion(4))
        );
    }

    #[test]
    fn auth_bytes() {
        assert_eq!(
            auth_request("user", "pw").unwrap(),
            [0x01, 4, b'u', b's', b'e', b'r', 2, b'p', b'w']
        );
        assert_eq!(auth_request("u", "").unwrap(), [0x01, 1, b'u', 0]);
        assert_eq!(auth_request("", "x"), Err(Socks5Error::EmptyUsername));
        let long = "a".repeat(256);
        assert_eq!(
            auth_request(&long, "x"),
            Err(Socks5Error::FieldTooLong("username"))
        );
        assert_eq!(
            auth_request("u", &long),
            Err(Socks5Error::FieldTooLong("password"))
        );
        let max = "a".repeat(255);
        assert_eq!(auth_request(&max, &max).unwrap().len(), 3 + 255 + 255);

        assert_eq!(parse_auth_reply([1, 0]), Ok(()));
        assert_eq!(parse_auth_reply([1, 1]), Err(Socks5Error::AuthFailed));
        assert_eq!(parse_auth_reply([1, 0xFF]), Err(Socks5Error::AuthFailed));
        assert_eq!(
            parse_auth_reply([5, 0]),
            Err(Socks5Error::BadAuthVersion(5))
        );
    }

    #[test]
    fn connect_ipv4() {
        assert_eq!(
            connect_request(&v4("127.0.0.1:80")).unwrap(),
            [0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50]
        );
        assert_eq!(
            connect_request(&v4("192.0.2.7:6881")).unwrap(),
            [5, 1, 0, 1, 192, 0, 2, 7, 0x1A, 0xE1]
        );
    }

    #[test]
    fn connect_ipv6() {
        let req = connect_request(&v4("[2001:db8::1]:443")).unwrap();
        let mut want = vec![5, 1, 0, 4, 0x20, 0x01, 0x0d, 0xb8];
        want.extend_from_slice(&[0; 11]);
        want.extend_from_slice(&[1, 0x01, 0xBB]);
        assert_eq!(req, want);
    }

    #[test]
    fn connect_domain_is_unresolved() {
        let req = connect_request(&TargetAddr::Domain("example.com".into(), 443)).unwrap();
        let mut want = vec![5, 1, 0, 3, 11];
        want.extend_from_slice(b"example.com");
        want.extend_from_slice(&[0x01, 0xBB]);
        assert_eq!(req, want);
        assert_eq!(
            connect_request(&TargetAddr::Domain(String::new(), 1)),
            Err(Socks5Error::EmptyDomain)
        );
        assert_eq!(
            connect_request(&TargetAddr::Domain("a".repeat(256), 1)),
            Err(Socks5Error::FieldTooLong("domain name"))
        );
        assert_eq!(
            connect_request(&TargetAddr::Domain("a".repeat(255), 1))
                .unwrap()
                .len(),
            REPLY_MAX
        );
    }

    #[test]
    fn target_from_host() {
        assert_eq!(TargetAddr::from_host("10.0.0.1", 5), v4("10.0.0.1:5"));
        assert_eq!(TargetAddr::from_host("[::1]", 5), v4("[::1]:5"));
        assert_eq!(TargetAddr::from_host("::1", 5), v4("[::1]:5"));
        assert_eq!(
            TargetAddr::from_host("tracker.example", 80),
            TargetAddr::Domain("tracker.example".into(), 80)
        );
    }

    #[test]
    fn reply_ipv4_incremental() {
        let full = [5, 0, 0, 1, 10, 0, 0, 2, 0x1F, 0x90, 0xAA];
        assert_eq!(parse_reply(&[]), Ok(Reply::NeedMore(2)));
        assert_eq!(parse_reply(&full[..1]), Ok(Reply::NeedMore(2)));
        assert_eq!(parse_reply(&full[..2]), Ok(Reply::NeedMore(5)));
        assert_eq!(parse_reply(&full[..5]), Ok(Reply::NeedMore(10)));
        assert_eq!(parse_reply(&full[..9]), Ok(Reply::NeedMore(10)));
        let done = Reply::Done {
            bound: v4("10.0.0.2:8080"),
            len: 10,
        };
        assert_eq!(parse_reply(&full[..10]), Ok(done.clone()));
        // Trailing tunnelled bytes are not consumed.
        assert_eq!(parse_reply(&full), Ok(done));
    }

    #[test]
    fn reply_ipv6_and_domain() {
        let mut r = vec![5, 0, 0, 4];
        r.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        r.extend_from_slice(&[0, 1]);
        assert_eq!(
            parse_reply(&r),
            Ok(Reply::Done {
                bound: v4("[::1]:1"),
                len: 22
            })
        );
        let mut r = vec![5, 0, 0, 3, 4];
        r.extend_from_slice(b"host");
        assert_eq!(parse_reply(&r), Ok(Reply::NeedMore(11)));
        r.extend_from_slice(&[0, 80]);
        assert_eq!(
            parse_reply(&r),
            Ok(Reply::Done {
                bound: TargetAddr::Domain("host".into(), 80),
                len: 11
            })
        );
        assert_eq!(
            parse_reply(&[5, 0, 0, 3, 0, 0, 0]),
            Err(Socks5Error::EmptyDomain)
        );
        assert_eq!(
            parse_reply(&[5, 0, 0, 2, 0]),
            Err(Socks5Error::BadAddressType(2))
        );
        assert_eq!(parse_reply(&[4, 0]), Err(Socks5Error::BadVersion(4)));
    }

    #[test]
    fn every_reply_code() {
        let expected = [
            (1, ReplyError::GeneralFailure, io::ErrorKind::Other),
            (2, ReplyError::NotAllowed, io::ErrorKind::PermissionDenied),
            (
                3,
                ReplyError::NetworkUnreachable,
                io::ErrorKind::NetworkUnreachable,
            ),
            (
                4,
                ReplyError::HostUnreachable,
                io::ErrorKind::HostUnreachable,
            ),
            (
                5,
                ReplyError::ConnectionRefused,
                io::ErrorKind::ConnectionRefused,
            ),
            (6, ReplyError::TtlExpired, io::ErrorKind::TimedOut),
            (
                7,
                ReplyError::CommandNotSupported,
                io::ErrorKind::Unsupported,
            ),
            (
                8,
                ReplyError::AddressTypeNotSupported,
                io::ErrorKind::Unsupported,
            ),
        ];
        assert_eq!(ReplyError::from_code(0), None);
        for (code, err, kind) in expected {
            assert_eq!(ReplyError::from_code(code), Some(err));
            assert_eq!(err.code(), code);
            assert_eq!(err.io_kind(), kind);
            // Reported after only two bytes, and with the full reply too.
            assert_eq!(parse_reply(&[5, code]), Err(Socks5Error::Rejected(err)));
            assert_eq!(
                parse_reply(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]),
                Err(Socks5Error::Rejected(err))
            );
            let io_err: io::Error = Socks5Error::Rejected(err).into();
            assert_eq!(io_err.kind(), kind);
            assert!(!err.to_string().is_empty());
        }
        for code in 9..=255u8 {
            let err = ReplyError::from_code(code).unwrap();
            assert_eq!(err, ReplyError::Unassigned(code));
            assert_eq!(err.code(), code);
            assert_eq!(err.io_kind(), io::ErrorKind::Other);
            assert_eq!(parse_reply(&[5, code]), Err(Socks5Error::Rejected(err)));
        }
    }

    #[test]
    fn random_replies_never_panic() {
        let mut rng = Rng::new(0x50C5_0005);
        for _ in 0..20_000 {
            let len = rng.below(40) as usize;
            let mut buf = rng.bytes(len);
            // Bias towards plausible headers so deeper paths run.
            if rng.below(2) == 0 {
                if let Some(b) = buf.get_mut(0) {
                    *b = 5;
                }
                if let Some(b) = buf.get_mut(1) {
                    *b = 0;
                }
                if let Some(b) = buf.get_mut(3) {
                    *b = [1, 3, 4][rng.below(3) as usize];
                }
            }
            match parse_reply(&buf) {
                Ok(Reply::NeedMore(n)) => assert!(n > buf.len() && n <= REPLY_MAX),
                Ok(Reply::Done { len, .. }) => assert!(len <= buf.len()),
                Err(_) => {}
            }
            let two = [rng.below(256) as u8, rng.below(256) as u8];
            let _ = parse_method_selection(two, rng.below(2) == 0);
            let _ = parse_auth_reply(two);
            let s = String::from_utf8_lossy(&rng.bytes(len)).into_owned();
            let _ = ProxyConfig::parse(&format!("socks5://{s}"));
        }
    }

    #[test]
    fn connect_then_reply_round_trip() {
        // A reply that echoes the request address parses back to the same target.
        for t in [
            v4("1.2.3.4:5"),
            v4("[2001:db8::2]:65535"),
            TargetAddr::Domain("peer.example".into(), 6881),
        ] {
            let mut req = connect_request(&t).unwrap();
            req[1] = 0; // CMD byte becomes REP = succeeded
            let len = req.len();
            assert_eq!(parse_reply(&req), Ok(Reply::Done { bound: t, len }));
        }
    }

    #[test]
    fn proxy_url_parse() {
        let p = ProxyConfig::parse("socks5://127.0.0.1:9050").unwrap();
        assert_eq!(p.host, "127.0.0.1");
        assert_eq!(p.port, 9050);
        assert_eq!(p.username, None);
        assert_eq!(p.credentials(), None);

        let p: ProxyConfig = "socks5://al%40ice:p%3Ass%20w@proxy.example:1081/"
            .parse()
            .unwrap();
        assert_eq!(p.host, "proxy.example");
        assert_eq!(p.port, 1081);
        assert_eq!(p.username.as_deref(), Some("al@ice"));
        assert_eq!(p.password.as_deref(), Some("p:ss w"));
        assert_eq!(p.credentials(), Some(("al@ice", "p:ss w")));

        let p = ProxyConfig::parse("SOCKS5H://u@[::1]").unwrap();
        assert_eq!(p.host, "::1");
        assert_eq!(p.port, DEFAULT_PORT);
        assert_eq!(p.credentials(), Some(("u", "")));

        // A raw '@' in the password still works: the last '@' splits.
        let p = ProxyConfig::parse("socks5://u:a@b@h:1").unwrap();
        assert_eq!(p.password.as_deref(), Some("a@b"));
        assert_eq!(p.host, "h");

        for bad in [
            "",
            "127.0.0.1:1080",
            "http://h:1",
            "socks4://h:1",
            "socks5://",
            "socks5://:1080",
            "socks5://h:0",
            "socks5://h:65536",
            "socks5://h:+1",
            "socks5://h:x",
            "socks5://::1:1080",
            "socks5://[::1",
            "socks5://[::1]x",
            "socks5://[nothost]:1",
            "socks5://h:1/path",
            "socks5://h:1?q",
            "socks5://:pw@h:1",
            "socks5://u%zz@h:1",
            "socks5://u%ff@h:1",
            "socks5://bad host:1",
        ] {
            assert!(ProxyConfig::parse(bad).is_err(), "{bad} should fail");
        }
        let long = format!("socks5://{}:x@h:1", "a".repeat(256));
        assert_eq!(
            ProxyConfig::parse(&long),
            Err(Socks5Error::FieldTooLong("username"))
        );
    }

    #[test]
    fn display_redacts_password() {
        let p = ProxyConfig::parse("socks5://user:hunter2@[::1]:1080").unwrap();
        assert_eq!(p.to_string(), "socks5://user:***@[::1]:1080");
        assert!(!format!("{p:?}").contains("hunter2"));
        let p = ProxyConfig::parse("socks5://user@h:1").unwrap();
        assert_eq!(p.to_string(), "socks5://user@h:1");
        let p = ProxyConfig::parse("socks5://h:2").unwrap();
        assert_eq!(p.to_string(), "socks5://h:2");
        // Display output parses back (minus the redacted password).
        assert_eq!(ProxyConfig::parse(&p.to_string()).unwrap(), p);
    }

    #[test]
    fn io_error_kinds() {
        let e: io::Error = Socks5Error::AuthFailed.into();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        let e: io::Error = Socks5Error::BadVersion(4).into();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        let e: io::Error = Socks5Error::EmptyDomain.into();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn handshake_over_duplex() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let srv = tokio::spawn(async move {
            let mut g = [0u8; 4];
            server.read_exact(&mut g).await.unwrap();
            assert_eq!(g, [5, 2, 0, 2]);
            server.write_all(&[5, 2]).await.unwrap();
            let mut a = [0u8; 7];
            server.read_exact(&mut a).await.unwrap();
            assert_eq!(a, [1, 1, b'u', 3, b'p', b'w', b'd']);
            server.write_all(&[1, 0]).await.unwrap();
            let mut r = [0u8; 11];
            server.read_exact(&mut r).await.unwrap();
            assert_eq!(r, [5, 1, 0, 3, 4, b'n', b'a', b'm', b'e', 0, 7]);
            // Reply plus tunnelled data in one write: the client must not eat "hi".
            server
                .write_all(&[5, 0, 0, 1, 9, 9, 9, 9, 0, 1, b'h', b'i'])
                .await
                .unwrap();
            server
        });
        let bound = handshake(
            &mut client,
            &TargetAddr::Domain("name".into(), 7),
            Some(("u", "pwd")),
        )
        .await
        .unwrap();
        assert_eq!(bound, v4("9.9.9.9:1"));
        let mut hi = [0u8; 2];
        client.read_exact(&mut hi).await.unwrap();
        assert_eq!(&hi, b"hi");
        drop(srv.await.unwrap());
    }

    #[tokio::test]
    async fn handshake_rejects_before_sending_bad_input() {
        let (mut client, _server) = tokio::io::duplex(64);
        let err = handshake(&mut client, &TargetAddr::Domain(String::new(), 1), None)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
}
