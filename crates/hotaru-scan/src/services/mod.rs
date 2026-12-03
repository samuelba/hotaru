//! What runs behind an open port: a web page, a certificate, a printer, a camera, a file
//! share, a remote desktop, an SSH server or a greeting.

pub mod http;
pub mod ipp;
pub mod rdp;
pub mod rtsp;
pub mod smb;
pub mod tls;
pub mod vnc;

use std::net::IpAddr;
use std::time::Duration;

use tokio::io::AsyncReadExt as _;
use tokio::net::TcpStream;

use crate::host::{Http, Service};

/// Ports that speak TLS from the first byte, with HTTP inside on the web ones.
const TLS_PORTS: &[u16] = &[
    443, 465, 636, 853, 993, 995, 5001, 5986, 8006, 8443, 8883, 9443,
];
const HTTPS_PORTS: &[u16] = &[443, 5001, 8006, 8443, 9443];
/// Ports where the client speaks first, so waiting for a greeting only wastes time.
const HTTP_PORTS: &[u16] = &[
    80, 81, 3000, 5000, 7000, 8000, 8008, 8080, 8081, 8123, 8888, 9000, 9090, 32400,
];
/// How long a server gets to greet before the client tries HTTP.
const GREETING: Duration = Duration::from_millis(600);

/// Finds out what answers on `port`, within `timeout`.
pub async fn detect(ip: IpAddr, port: u16, timeout: Duration) -> Option<Service> {
    tokio::time::timeout(timeout, detect_unbounded(ip, port))
        .await
        .ok()
        .flatten()
}

async fn detect_unbounded(ip: IpAddr, port: u16) -> Option<Service> {
    if let Some(service) = ask(ip, port).await {
        return Some(service);
    }
    let connect = || TcpStream::connect(crate::scope::socket(ip, port));
    let host = crate::scope::url_host(ip);
    if TLS_PORTS.contains(&port) {
        let (mut session, certificate) = tls::handshake(connect().await.ok()?, ip).await?;
        if HTTPS_PORTS.contains(&port)
            && let Some(response) = http::get(&mut session, &host, "/").await
        {
            return Some(Service::Http(Http {
                tls: certificate,
                ..response.into_http()
            }));
        }
        return certificate.map(Service::Tls);
    }
    let mut stream = connect().await.ok()?;
    if !HTTP_PORTS.contains(&port)
        && let Some(greeting) = greeting(&mut stream).await
    {
        if vnc::version(&greeting).is_some()
            && let Some(vnc) = vnc::handshake(&mut stream, &greeting).await
        {
            return Some(Service::Vnc(vnc));
        }
        return Some(classify_greeting(&greeting));
    }
    if let Some(response) = http::get(&mut stream, &host, "/").await {
        return Some(Service::Http(response.into_http()));
    }
    None
}

/// Protocols where the client speaks first, asked on the ports they usually have.
async fn ask(ip: IpAddr, port: u16) -> Option<Service> {
    match port {
        631 => ipp::probe(ip, port).await.map(Service::Ipp),
        554 | 8554 => rtsp::probe(ip, port).await.map(Service::Rtsp),
        445 => smb::probe(ip, port).await.map(Service::Smb),
        3389 => rdp::probe(ip, port).await.map(Service::Rdp),
        _ => None,
    }
}

async fn greeting(stream: &mut TcpStream) -> Option<String> {
    let mut buffer = [0; 512];
    let length = tokio::time::timeout(GREETING, stream.read(&mut buffer))
        .await
        .ok()?
        .ok()?;
    readable(&buffer[..length])
}

/// The first line of a greeting as text, or nothing when the server spoke a binary protocol.
fn readable(raw: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(&without_telnet_commands(raw)).into_owned();
    let line = text.lines().find(|line| !line.trim().is_empty())?;
    if line
        .chars()
        .any(|c| c.is_control() && c != '\t' && c != '\r')
    {
        return None;
    }
    let line = http::clip(&line.replace(char::REPLACEMENT_CHARACTER, ""), 120);
    line.chars().any(char::is_alphanumeric).then_some(line)
}

/// The bytes left once Telnet option negotiation (`IAC …`) is taken out.
fn without_telnet_commands(raw: &[u8]) -> Vec<u8> {
    const IAC: u8 = 0xff;
    const SB: u8 = 0xfa;
    const SE: u8 = 0xf0;
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] != IAC {
            out.push(raw[i]);
            i += 1;
            continue;
        }
        i += match raw.get(i + 1) {
            Some(&IAC) => {
                out.push(IAC);
                2
            }
            Some(&SB) => raw[i..]
                .windows(2)
                .position(|pair| pair == [IAC, SE])
                .map_or(raw.len() - i, |end| end + 2),
            Some(0xfb..=0xfe) => 3,
            _ => 2,
        };
    }
    out
}

fn classify_greeting(line: &str) -> Service {
    if line.starts_with("SSH-") {
        Service::Ssh {
            version: line.to_owned(),
        }
    } else {
        Service::Banner {
            text: line.to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    const LOCALHOST: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    use tokio::io::AsyncWriteExt as _;
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn ipv6_web_servers_get_a_bracketed_host() {
        let Ok(listener) = TcpListener::bind("[::1]:0").await else {
            return;
        };
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            let length = socket.read(&mut request).await.unwrap();
            let _ = socket
                .write_all(b"HTTP/1.0 200 OK\r\n\r\n<title>Six</title>")
                .await;
            String::from_utf8_lossy(&request[..length]).into_owned()
        });
        let ip = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
        let service = detect(ip, port, Duration::from_secs(3)).await;
        assert_eq!(service.unwrap().summary(), "Six");
        assert!(server.await.unwrap().contains("Host: [::1]\r\n"));
    }

    async fn serve_once(reply: &'static [u8], wait_for_request: bool) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            if wait_for_request {
                let mut request = [0; 1024];
                let _ = socket.read(&mut request).await;
            }
            let _ = socket.write_all(reply).await;
        });
        port
    }

    #[tokio::test]
    async fn greetings_name_the_server() {
        let port = serve_once(b"SSH-2.0-OpenSSH_9.6\r\n", false).await;
        assert_eq!(
            detect(LOCALHOST, port, Duration::from_secs(3)).await,
            Some(Service::Ssh {
                version: "SSH-2.0-OpenSSH_9.6".to_owned()
            })
        );
        let port = serve_once(b"220 nas FTP server ready\r\n", false).await;
        assert_eq!(
            detect(LOCALHOST, port, Duration::from_secs(3)).await,
            Some(Service::Banner {
                text: "220 nas FTP server ready".to_owned()
            })
        );
    }

    #[tokio::test]
    async fn vnc_greetings_lead_to_the_security_types() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.write_all(b"RFB 003.008\n").await.unwrap();
            let mut reply = [0; 12];
            socket.read_exact(&mut reply).await.unwrap();
            socket.write_all(b"\x02\x01\x02").await.unwrap();
        });
        let Some(Service::Vnc(vnc)) = detect(LOCALHOST, port, Duration::from_secs(3)).await else {
            panic!("expected VNC");
        };
        assert_eq!(vnc.version, "3.8");
        assert!(vnc.open());
    }

    #[test]
    fn telnet_negotiation_is_not_a_greeting() {
        let negotiation = b"\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23\xff\xfd\x27";
        assert_eq!(readable(negotiation), None);
        let with_text = b"\xff\xfb\x01\xff\xfa\x18\x01\xff\xf0\r\nnas login: ";
        assert_eq!(readable(with_text).as_deref(), Some("nas login:"));
    }

    #[test]
    fn binary_greetings_are_dropped() {
        assert_eq!(readable(b"J\0\0\0\n8.0.32\0"), None);
        assert_eq!(readable(b"\x80\x81\x82\r\n"), None);
    }

    #[test]
    fn stray_bytes_are_left_out_of_a_text_greeting() {
        assert_eq!(
            readable(b"220 Willkommen \xe4 FTP\r\n").as_deref(),
            Some("220 Willkommen FTP")
        );
    }

    #[tokio::test]
    async fn quiet_servers_are_asked_for_a_web_page() {
        let port = serve_once(
            b"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n<title>Pi-hole</title>",
            true,
        )
        .await;
        let Some(Service::Http(http)) = detect(LOCALHOST, port, Duration::from_secs(3)).await
        else {
            panic!("expected a web page");
        };
        assert_eq!(http.title.as_deref(), Some("Pi-hole"));
        assert_eq!(http.server.as_deref(), Some("nginx"));
    }

    #[tokio::test]
    async fn silence_is_no_service() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (_socket, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        assert_eq!(
            detect(LOCALHOST, port, Duration::from_millis(900)).await,
            None
        );
    }
}
