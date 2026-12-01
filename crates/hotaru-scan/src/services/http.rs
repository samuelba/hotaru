//! A small HTTP/1.0 client: enough to read a status, a few headers and a page title from a
//! device's web interface or a UPnP description.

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
    pub body: String,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn into_http(self) -> Http {
        Http {
            status: self.status,
            server: self.header("server").map(|server| clip(server, 80)),
            title: title(&self.body),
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
        "GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: hotaru/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    stream.write_all(request.as_bytes()).await.ok()?;
    let mut raw = Vec::new();
    let mut chunk = [0; 4096];
    // Devices that keep the connection open despite `Connection: close` still sent what
    // matters: reading stops at the announced length, or when nothing more arrives for a while.
    while raw.len() < MAX_RESPONSE && !complete(&raw) {
        match tokio::time::timeout(IDLE, stream.read(&mut chunk)).await {
            Ok(Ok(length)) if length > 0 => raw.extend_from_slice(&chunk[..length]),
            _ => break,
        }
    }
    parse(&raw)
}

/// Whether `raw` holds the whole response its `Content-Length` announces.
fn complete(raw: &[u8]) -> bool {
    let Some(end) = raw.windows(4).position(|window| window == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
    head.lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|length| length.trim().parse::<usize>().ok())
        .is_some_and(|length| raw.len() >= end + 4 + length)
}

pub fn parse(raw: &[u8]) -> Option<Response> {
    let text = String::from_utf8_lossy(raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .unwrap_or((&text, ""));
    let mut lines = head.lines();
    let status_line = lines.next()?;
    if !status_line.starts_with("HTTP/") {
        return None;
    }
    let status = status_line.split_whitespace().nth(1)?.parse().ok()?;
    let headers = lines
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            Some((key.trim().to_owned(), value.trim().to_owned()))
        })
        .collect();
    Some(Response {
        status,
        headers,
        body: body.to_owned(),
    })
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
        assert!(!complete(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc"
        ));
        assert!(complete(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabcde"
        ));
        assert!(!complete(b"HTTP/1.1 200 OK\r\n\r\nabcde"));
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
