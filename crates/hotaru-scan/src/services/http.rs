//! A small HTTP/1.0 client: enough to read a status, a few headers and a page title from a
//! device's web interface or a UPnP description. RTSP and IPP share its framing.

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::host::Http;

/// Bodies are cut here: titles and UPnP descriptions sit near the top.
const MAX_RESPONSE: usize = 64 * 1024;
/// How long a quiet server gets before the response counts as ended.
const IDLE: std::time::Duration = std::time::Duration::from_millis(1500);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// How the end of a response that announces no length is found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lengthless {
    /// The body runs until the server closes, as in HTTP/1.0.
    UntilClose,
    /// There is no body, as in RTSP.
    Empty,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn into_http(self) -> Http {
        Http {
            status: self.status,
            server: self.header("server").map(|server| clip(server, 80)),
            title: title(&self.text()),
            tls: None,
        }
    }
}

/// Sends `GET path` for `host` over `stream` and reads what comes back.
pub async fn get<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    path: &str,
) -> Option<Response> {
    let request = format!(
        "GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: {}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        user_agent()
    );
    parse(&exchange(stream, request.as_bytes(), Lengthless::UntilClose).await?)
}

pub fn user_agent() -> String {
    format!("hotaru/{}", env!("CARGO_PKG_VERSION"))
}

/// Sends `request` over `stream` and reads the raw response.
pub async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    request: &[u8],
    lengthless: Lengthless,
) -> Option<Vec<u8>> {
    stream.write_all(request).await.ok()?;
    let mut raw = Vec::new();
    let mut chunk = [0; 4096];
    // Devices that keep the connection open despite `Connection: close` still sent what
    // matters: reading stops at the announced length, or when nothing more arrives for a while.
    while raw.len() < MAX_RESPONSE && !complete(&raw, lengthless) {
        match tokio::time::timeout(IDLE, stream.read(&mut chunk)).await {
            Ok(Ok(length)) if length > 0 => raw.extend_from_slice(&chunk[..length]),
            _ => break,
        }
    }
    (!raw.is_empty()).then_some(raw)
}

fn head_end(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|window| window == b"\r\n\r\n")
}

/// Whether `raw` holds the whole response.
fn complete(raw: &[u8], lengthless: Lengthless) -> bool {
    let Some(end) = head_end(raw) else {
        return false;
    };
    let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
    let header = |name: &str| {
        head.lines()
            .find_map(|line| line.strip_prefix(name))
            .map(str::trim)
    };
    let body = &raw[end + 4..];
    if let Some(length) = header("content-length:").and_then(|length| length.parse::<usize>().ok())
    {
        body.len() >= length
    } else if header("transfer-encoding:").is_some_and(|coding| coding.contains("chunked")) {
        chunks(body).1
    } else {
        lengthless == Lengthless::Empty
    }
}

/// Reads an HTTP response.
pub fn parse(raw: &[u8]) -> Option<Response> {
    parse_as(raw, "HTTP/")
}

/// Reads a response whose status line starts with `protocol`, such as `RTSP/`.
pub fn parse_as(raw: &[u8], protocol: &str) -> Option<Response> {
    let (head, body) = match head_end(raw) {
        Some(end) => (&raw[..end], &raw[end + 4..]),
        None => raw
            .windows(2)
            .position(|window| window == b"\n\n")
            .map_or((raw, &[][..]), |end| (&raw[..end], &raw[end + 2..])),
    };
    let head = String::from_utf8_lossy(head);
    let mut lines = head.lines();
    let status_line = lines.next()?;
    if !status_line.starts_with(protocol) {
        return None;
    }
    let status = status_line.split_whitespace().nth(1)?.parse().ok()?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            Some((key.trim().to_owned(), value.trim().to_owned()))
        })
        .collect();
    let chunked = headers.iter().any(|(key, value)| {
        key.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
    });
    Some(Response {
        status,
        headers,
        body: if chunked {
            dechunk(body)
        } else {
            body.to_vec()
        },
    })
}

/// The body of a chunked response, as far as it arrived.
fn dechunk(raw: &[u8]) -> Vec<u8> {
    chunks(raw).0
}

/// The data of the chunks in `raw`, and whether the last chunk and its trailers arrived.
fn chunks(mut raw: &[u8]) -> (Vec<u8>, bool) {
    let mut body = Vec::new();
    while let Some(line_end) = raw.windows(2).position(|window| window == b"\r\n") {
        let size = String::from_utf8_lossy(&raw[..line_end]);
        let Ok(size) = usize::from_str_radix(size.split(';').next().unwrap_or("").trim(), 16)
        else {
            break;
        };
        let data = &raw[line_end + 2..];
        if size == 0 {
            let finished = data.starts_with(b"\r\n") || head_end(data).is_some();
            return (body, finished);
        }
        body.extend_from_slice(&data[..size.min(data.len())]);
        let Some(rest) = data.get(size..).and_then(|rest| rest.get(2..)) else {
            break;
        };
        raw = rest;
    }
    (body, false)
}

/// The page's `<title>`, tidied.
pub fn title(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let open = lower.find("<title")?;
    let start = open + lower[open..].find('>')? + 1;
    let end = start + lower[start..].find("</title")?;
    let title = clip(&unescape(&body[start..end]), 120);
    (!title.is_empty()).then_some(title)
}

/// The text between `<tag>` and `</tag>`, as UPnP descriptions spell their fields.
pub fn element(xml: &str, tag: &str) -> Option<String> {
    let start = xml.find(&format!("<{tag}>"))? + tag.len() + 2;
    let end = start + xml[start..].find(&format!("</{tag}>"))?;
    let value = clip(&unescape(&xml[start..end]), 120);
    (!value.is_empty()).then_some(value)
}

fn unescape(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&nbsp;", " ")
        .replace("&amp;", "&")
}

/// One line of at most `limit` characters, without control characters.
pub fn clip(text: &str, limit: usize) -> String {
    let line: String = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    if line.chars().count() > limit {
        let mut cut: String = line.chars().take(limit - 1).collect();
        cut.push('…');
        cut
    } else {
        line
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn responses_parse() {
        let raw = b"HTTP/1.1 200 OK\r\nServer: lighttpd/1.4\r\nContent-Type: text/html\r\n\r\n<html><head><TITLE>\n  FRITZ!Box &amp; more </TITLE></head>";
        let response = parse(raw).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.header("content-type"), Some("text/html"));
        let http = response.into_http();
        assert_eq!(http.server.as_deref(), Some("lighttpd/1.4"));
        assert_eq!(http.title.as_deref(), Some("FRITZ!Box & more"));
    }

    #[test]
    fn responses_end_at_their_announced_length() {
        let close = Lengthless::UntilClose;
        assert!(!complete(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc",
            close
        ));
        assert!(complete(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabcde",
            close
        ));
        assert!(!complete(b"HTTP/1.1 200 OK\r\n\r\nabcde", close));
        assert!(complete(
            b"RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n",
            Lengthless::Empty
        ));
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n";
        assert!(!complete(chunked, close));
        assert!(complete(&[&chunked[..], b"0\r\n\r\n"].concat(), close));
    }

    #[test]
    fn chunked_bodies_are_joined() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n";
        assert_eq!(parse(raw).unwrap().body, b"abcde");
        assert_eq!(dechunk(b"5\r\nab"), b"ab");
        assert_eq!(dechunk(b"zz\r\n"), b"");
        assert_eq!(dechunk(b"ffffffffffffffff\r\nabc"), b"abc");
        assert_eq!(chunks(b"3\r\n0\r\n\r\n\r\n"), (b"0\r\n".to_vec(), false));
        assert!(chunks(b"3\r\nabc\r\n0;x=y\r\nExpires: 0\r\n\r\n").1);
    }

    #[test]
    fn other_protocols_share_the_framing() {
        let raw = b"RTSP/1.0 401 Unauthorized\r\nCSeq: 2\r\n\r\n";
        assert_eq!(parse_as(raw, "RTSP/").unwrap().status, 401);
        assert_eq!(parse(raw), None);
    }

    #[tokio::test]
    async fn servers_that_keep_the_connection_open_still_answer() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut request = [0; 1024];
            let _ = server.read(&mut request).await;
            server
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n<title>x</title>")
                .await
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        });
        let started = std::time::Instant::now();
        let response = get(&mut client, "h", "/").await.unwrap();
        assert!(started.elapsed() < IDLE);
        assert_eq!(response.status, 200);
    }

    #[test]
    fn non_http_answers_are_refused() {
        assert_eq!(parse(b"SSH-2.0-OpenSSH\r\n"), None);
        assert_eq!(parse(b""), None);
        assert_eq!(parse(b"HTTP/1.1 abc\r\n\r\n"), None);
    }

    #[test]
    fn titles_and_elements_are_tidied() {
        assert_eq!(title("<title></title>"), None);
        assert_eq!(title("no title here"), None);
        let long = format!("<title>{}</title>", "a".repeat(300));
        assert_eq!(title(&long).unwrap().chars().count(), 120);
        let xml =
            "<device><friendlyName>Living Room</friendlyName><modelName>One</modelName></device>";
        assert_eq!(element(xml, "friendlyName").as_deref(), Some("Living Room"));
        assert_eq!(element(xml, "manufacturer"), None);
        assert_eq!(clip("a\u{7}b\tc", 10), "ab c");
        assert_eq!(unescape("&amp;lt;"), "&lt;");
    }

    #[tokio::test]
    async fn requests_go_out_and_answers_come_back() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let serve = async move {
            let mut request = vec![0; 1024];
            let length = server.read(&mut request).await.unwrap();
            let request = String::from_utf8_lossy(&request[..length]).into_owned();
            server
                .write_all(b"HTTP/1.0 204 No Content\r\n\r\n")
                .await
                .unwrap();
            drop(server);
            request
        };
        let (response, request) = tokio::join!(get(&mut client, "10.0.0.1", "/desc.xml"), serve);
        assert!(request.starts_with("GET /desc.xml HTTP/1.0\r\nHost: 10.0.0.1\r\n"));
        assert_eq!(response.unwrap().status, 204);
    }
}
