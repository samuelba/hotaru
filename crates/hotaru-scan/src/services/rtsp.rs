//! Asking a streaming server, mostly a camera, what it is with RTSP OPTIONS and DESCRIBE.

use std::net::IpAddr;

use tokio::net::TcpStream;

use super::http::{self, Lengthless, Response};
use crate::host::Rtsp;

/// Asks the RTSP server on `port` about itself and its default stream.
pub async fn probe(ip: IpAddr, port: u16) -> Option<Rtsp> {
    let mut stream = TcpStream::connect(crate::scope::socket(ip, port))
        .await
        .ok()?;
    let url = format!("rtsp://{}:{port}/", crate::scope::url_host(ip));
    let options = send(&mut stream, "OPTIONS", &url, 1).await?;
    let mut rtsp = Rtsp {
        status: options.status,
        server: server(&options),
        realm: realm(&options),
        stream: None,
    };
    if let Some(describe) = send(&mut stream, "DESCRIBE", &url, 2).await {
        rtsp.status = describe.status;
        rtsp.server = rtsp.server.or_else(|| server(&describe));
        rtsp.realm = rtsp.realm.or_else(|| realm(&describe));
        rtsp.stream = session_name(&describe.text());
    }
    Some(rtsp)
}

async fn send(stream: &mut TcpStream, method: &str, url: &str, sequence: u32) -> Option<Response> {
    let request = format!(
        "{method} {url} RTSP/1.0\r\nCSeq: {sequence}\r\nUser-Agent: {}\r\nAccept: application/sdp\r\n\r\n",
        http::user_agent()
    );
    let raw = http::exchange(stream, request.as_bytes(), Lengthless::Empty).await?;
    http::parse_as(&raw, "RTSP/")
}

fn server(response: &Response) -> Option<String> {
    response
        .header("server")
        .map(|server| http::clip(server, 80))
}

/// The realm of a login request, as in `Digest realm="IP Camera(C6214)", nonce=…`.
fn realm(response: &Response) -> Option<String> {
    response
        .headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("www-authenticate"))
        .find_map(|(_, value)| {
            let start = value.to_ascii_lowercase().find("realm=\"")? + 7;
            let end = start + value[start..].find('"')?;
            let realm = http::clip(&value[start..end], 80);
            (!realm.is_empty()).then_some(realm)
        })
}

/// The `s=` line of a stream description, unless it is a placeholder.
fn session_name(sdp: &str) -> Option<String> {
    let name = sdp.lines().find_map(|line| line.strip_prefix("s="))?;
    let name = http::clip(name, 80);
    let placeholder = name.is_empty() || name == "-" || name.eq_ignore_ascii_case("session");
    (!placeholder).then_some(name)
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn realms_and_stream_names_are_read() {
        let raw = b"RTSP/1.0 401 Unauthorized\r\nCSeq: 2\r\nWWW-Authenticate: Basic realm=\"x\"\r\nWWW-Authenticate: Digest REALM=\"IP Camera(C6214)\", nonce=\"abc\"\r\n\r\n";
        let response = http::parse_as(raw, "RTSP/").unwrap();
        assert_eq!(realm(&response).as_deref(), Some("x"));
        let raw = b"RTSP/1.0 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"\"\r\n\r\n";
        assert_eq!(realm(&http::parse_as(raw, "RTSP/").unwrap()), None);
        assert_eq!(
            session_name("v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=Front door\r\n").as_deref(),
            Some("Front door")
        );
        assert_eq!(session_name("v=0\r\ns=-\r\n"), None);
        assert_eq!(session_name("v=0\r\n"), None);
    }

    #[tokio::test]
    async fn cameras_answer_options_and_describe_on_one_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut requests = String::new();
            let replies: [&[u8]; 2] = [
                b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: Hikvision-Webs\r\nPublic: OPTIONS, DESCRIBE\r\n\r\n",
                b"RTSP/1.0 401 Unauthorized\r\nCSeq: 2\r\nWWW-Authenticate: Digest realm=\"IP Camera(C6214)\"\r\n\r\n",
            ];
            for reply in replies {
                let mut request = [0; 1024];
                let length = socket.read(&mut request).await.unwrap();
                requests.push_str(&String::from_utf8_lossy(&request[..length]));
                socket.write_all(reply).await.unwrap();
            }
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            requests
        });
        let started = std::time::Instant::now();
        let rtsp = probe(std::net::Ipv4Addr::LOCALHOST.into(), port).await;
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        assert_eq!(
            rtsp,
            Some(Rtsp {
                status: 401,
                server: Some("Hikvision-Webs".to_owned()),
                realm: Some("IP Camera(C6214)".to_owned()),
                stream: None,
            })
        );
        server.abort();
    }

    #[tokio::test]
    async fn web_servers_are_no_rtsp() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            let _ = socket.read(&mut request).await;
            let _ = socket.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        });
        assert_eq!(
            probe(std::net::Ipv4Addr::LOCALHOST.into(), port).await,
            None
        );
    }
}
