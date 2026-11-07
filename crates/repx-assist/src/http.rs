//! A minimal, dependency-free HTTP/1.1 client for talking to a local model.
//!
//! Scope is intentionally tiny: plain `http://` (no TLS — local servers don't
//! need it, and TLS would mean a dependency), one request per connection
//! (`Connection: close`), `Content-Length` or chunked responses, hard timeouts,
//! and a response-size cap so a misbehaving server can't exhaust memory.
//!
//! The loopback check lives here too: analysis data about a binary must not
//! leave the machine unless the user explicitly opts in.

use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Largest response body we will buffer.
pub const MAX_RESPONSE: usize = 16 * 1024 * 1024;

/// A parsed `http://host[:port][/path]` URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    pub host: String,
    pub port: u16,
    /// Path prefix without a trailing slash, e.g. `/v1` (may be empty).
    pub path: String,
}

impl fmt::Display for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(f, "http://[{}]:{}{}", self.host, self.port, self.path)
        } else {
            write!(f, "http://{}:{}{}", self.host, self.port, self.path)
        }
    }
}

#[derive(Debug)]
pub enum HttpError {
    BadUrl(String),
    Unsupported(String),
    Connect(String, std::io::Error),
    Io(std::io::Error),
    Malformed(&'static str),
    TooLarge,
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpError::BadUrl(u) => write!(f, "invalid URL: {u}"),
            HttpError::Unsupported(why) => f.write_str(why),
            HttpError::Connect(target, e) => write!(f, "cannot connect to {target}: {e}"),
            HttpError::Io(e) => write!(f, "I/O error: {e}"),
            HttpError::Malformed(why) => write!(f, "malformed HTTP response: {why}"),
            HttpError::TooLarge => write!(f, "response exceeds {MAX_RESPONSE} bytes"),
        }
    }
}

impl std::error::Error for HttpError {}

/// Parse `http://host[:port][/path]`. `https://` is rejected with a clear
/// message; other schemes are invalid.
pub fn parse_url(s: &str) -> Result<Url, HttpError> {
    let rest = if let Some(r) = s.strip_prefix("http://") {
        r
    } else if s.starts_with("https://") {
        return Err(HttpError::Unsupported(
            "https endpoints are not supported (no TLS in repX's zero-dependency client); \
             use the local server's http:// address"
                .into(),
        ));
    } else {
        return Err(HttpError::BadUrl(s.into()));
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let (host, port) = if let Some(after) = authority.strip_prefix('[') {
        // [v6]:port
        let end = after.find(']').ok_or_else(|| HttpError::BadUrl(s.into()))?;
        let host = &after[..end];
        let port = match after[end + 1..].strip_prefix(':') {
            Some(p) => p.parse().map_err(|_| HttpError::BadUrl(s.into()))?,
            None if after[end + 1..].is_empty() => 80,
            None => return Err(HttpError::BadUrl(s.into())),
        };
        (host.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (
                h.to_string(),
                p.parse().map_err(|_| HttpError::BadUrl(s.into()))?,
            ),
            None => (authority.to_string(), 80),
        }
    };
    if host.is_empty() {
        return Err(HttpError::BadUrl(s.into()));
    }
    Ok(Url {
        host,
        port,
        path: path.trim_end_matches('/').to_string(),
    })
}

/// True if `host` names this machine: `localhost` or a loopback IP literal.
pub fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

/// A response: status code and decoded body.
#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

impl Response {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Send one request and read the full response.
///
/// `path` is appended to the URL's path prefix. `timeout` bounds the connect
/// and each read/write (a slow local model should get a generous value).
pub fn request(
    url: &Url,
    method: &str,
    path: &str,
    body: Option<&str>,
    timeout: Duration,
) -> Result<Response, HttpError> {
    let target = format!("{}:{}", url.host, url.port);
    let addr = (url.host.as_str(), url.port)
        .to_socket_addrs()
        .map_err(|e| HttpError::Connect(target.clone(), e))?
        .next()
        .ok_or_else(|| HttpError::BadUrl(url.to_string()))?;
    let mut stream = TcpStream::connect_timeout(&addr, timeout.min(Duration::from_secs(10)))
        .map_err(|e| HttpError::Connect(target.clone(), e))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(HttpError::Io)?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(HttpError::Io)?;

    let host_header = if url.host.contains(':') {
        format!("[{}]:{}", url.host, url.port)
    } else {
        target
    };
    let mut req = format!(
        "{method} {}{path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: repx/{}\r\n\
         Accept: application/json\r\nConnection: close\r\n",
        url.path,
        env!("CARGO_PKG_VERSION"),
    );
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            b.len()
        ));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).map_err(HttpError::Io)?;
    if let Some(b) = body {
        stream.write_all(b.as_bytes()).map_err(HttpError::Io)?;
    }
    stream.flush().map_err(HttpError::Io)?;

    read_response(&mut stream)
}

/// Read until the response is complete (by length, chunk terminator, or EOF).
pub fn read_response(r: &mut impl Read) -> Result<Response, HttpError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        if let Some(done) = complete_len(&buf)? {
            buf.truncate(done);
            break;
        }
        let n = r.read(&mut chunk).map_err(HttpError::Io)?;
        if n == 0 {
            break; // EOF: Connection: close
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_RESPONSE + 64 * 1024 {
            return Err(HttpError::TooLarge);
        }
    }
    parse_response(&buf)
}

/// If `buf` already holds a complete response, its total length.
fn complete_len(buf: &[u8]) -> Result<Option<usize>, HttpError> {
    let head_end = match find(buf, b"\r\n\r\n") {
        Some(i) => i + 4,
        None => return Ok(None),
    };
    let head = String::from_utf8_lossy(&buf[..head_end]);
    if let Some(len) = header(&head, "content-length") {
        let len: usize = len
            .parse()
            .map_err(|_| HttpError::Malformed("bad Content-Length"))?;
        if len > MAX_RESPONSE {
            return Err(HttpError::TooLarge);
        }
        return Ok((buf.len() >= head_end + len).then_some(head_end + len));
    }
    if header(&head, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        // Complete once the zero-length last chunk and its blank line arrive.
        return Ok(find(&buf[head_end..], b"\r\n0\r\n\r\n")
            .map(|i| head_end + i + 7)
            .or_else(|| {
                buf[head_end..]
                    .starts_with(b"0\r\n\r\n")
                    .then_some(head_end + 5)
            }));
    }
    Ok(None) // read to EOF
}

/// Parse a complete raw response.
pub fn parse_response(raw: &[u8]) -> Result<Response, HttpError> {
    let head_end = find(raw, b"\r\n\r\n").ok_or(HttpError::Malformed("no header terminator"))? + 4;
    let head = String::from_utf8_lossy(&raw[..head_end]);
    let status_line = head.lines().next().unwrap_or("");
    let mut parts = status_line.split_whitespace();
    if !parts.next().is_some_and(|v| v.starts_with("HTTP/1.")) {
        return Err(HttpError::Malformed("bad status line"));
    }
    let status: u16 = parts
        .next()
        .and_then(|c| c.parse().ok())
        .ok_or(HttpError::Malformed("bad status code"))?;
    let rest = &raw[head_end..];
    let body = if header(&head, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        decode_chunked(rest)?
    } else if let Some(len) = header(&head, "content-length") {
        let len: usize = len
            .parse()
            .map_err(|_| HttpError::Malformed("bad Content-Length"))?;
        rest.get(..len)
            .ok_or(HttpError::Malformed("body shorter than Content-Length"))?
            .to_vec()
    } else {
        rest.to_vec()
    };
    if body.len() > MAX_RESPONSE {
        return Err(HttpError::TooLarge);
    }
    Ok(Response { status, body })
}

fn decode_chunked(mut b: &[u8]) -> Result<Vec<u8>, HttpError> {
    let mut out = Vec::new();
    loop {
        let line_end = find(b, b"\r\n").ok_or(HttpError::Malformed("truncated chunk size"))?;
        let size_txt = String::from_utf8_lossy(&b[..line_end]);
        let size_hex = size_txt.split(';').next().unwrap_or("").trim(); // drop extensions
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| HttpError::Malformed("bad chunk size"))?;
        b = &b[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if out.len() + size > MAX_RESPONSE {
            return Err(HttpError::TooLarge);
        }
        let data = b
            .get(..size)
            .ok_or(HttpError::Malformed("truncated chunk"))?;
        out.extend_from_slice(data);
        b = b
            .get(size + 2..)
            .ok_or(HttpError::Malformed("missing chunk CRLF"))?;
    }
}

/// Case-insensitive header lookup in a raw header block.
fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert_eq!(
            parse_url("http://127.0.0.1:11434/v1/").unwrap(),
            Url {
                host: "127.0.0.1".into(),
                port: 11434,
                path: "/v1".into()
            }
        );
        let v6 = parse_url("http://[::1]:8080").unwrap();
        assert_eq!(
            (v6.host.as_str(), v6.port, v6.path.as_str()),
            ("::1", 8080, "")
        );
        assert_eq!(v6.to_string(), "http://[::1]:8080");
        assert_eq!(parse_url("http://localhost").unwrap().port, 80);
        assert!(matches!(
            parse_url("https://api.example.com"),
            Err(HttpError::Unsupported(_))
        ));
        assert!(matches!(parse_url("ftp://x"), Err(HttpError::BadUrl(_))));
        assert!(matches!(parse_url("http://:80"), Err(HttpError::BadUrl(_))));
        assert!(matches!(
            parse_url("http://h:notaport"),
            Err(HttpError::BadUrl(_))
        ));
    }

    #[test]
    fn loopback_detection() {
        for h in ["localhost", "LOCALHOST", "127.0.0.1", "127.8.9.10", "::1"] {
            assert!(is_loopback(h), "{h}");
        }
        for h in [
            "10.0.0.5",
            "192.168.1.2",
            "example.com",
            "0.0.0.0",
            "localhost.evil.com",
        ] {
            assert!(!is_loopback(h), "{h}");
        }
    }

    #[test]
    fn content_length_response() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX: y\r\n\r\nhelloEXTRA";
        let r = parse_response(raw).unwrap();
        assert_eq!((r.status, r.text().as_str()), (200, "hello"));
    }

    #[test]
    fn chunked_response_with_extensions() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        assert_eq!(parse_response(raw).unwrap().text(), "Wikipedia");
        assert!(
            parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n").is_err()
        );
    }

    #[test]
    fn read_stops_at_content_length_without_eof() {
        // A reader that would block forever after the body must not be read past it.
        struct NoEof(std::io::Cursor<Vec<u8>>);
        impl Read for NoEof {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                match self.0.read(b)? {
                    0 => panic!("read past the end of a complete response"),
                    n => Ok(n),
                }
            }
        }
        let mut r = NoEof(std::io::Cursor::new(
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\n\r\nnah".to_vec(),
        ));
        let resp = read_response(&mut r).unwrap();
        assert_eq!((resp.status, resp.text().as_str()), (404, "nah"));
    }

    #[test]
    fn rejects_garbage_and_oversize() {
        assert!(parse_response(b"not http\r\n\r\n").is_err());
        assert!(parse_response(b"HTTP/1.1 200 OK\r\n").is_err());
        let huge = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_RESPONSE + 1
        );
        assert!(matches!(
            complete_len(huge.as_bytes()),
            Err(HttpError::TooLarge)
        ));
    }
}
