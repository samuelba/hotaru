//! SSDP / UPnP: routers, TVs, speakers and media servers answer a multicast search with the
//! address of a description that names them.

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;

use crate::host::Upnp;
use crate::services::http;

const MULTICAST: SocketAddr = SocketAddr::V4(std::net::SocketAddrV4::new(
    Ipv4Addr::new(239, 255, 255, 250),
    1900,
));
const DESCRIPTION_TIMEOUT: Duration = Duration::from_secs(3);

fn search(target: &str) -> String {
    format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {target}\r\n\r\n"
    )
}

/// Searches for `window` from each of the addresses `from`, sending what each device says about
/// itself. The kernel would send a multicast search only out of the interface with the default
/// route, so each address gets its own socket that sends out of its interface.
pub async fn discover(
    window: Duration,
    from: Vec<Ipv4Addr>,
    found: mpsc::Sender<(Ipv4Addr, Upnp)>,
) {
    futures::future::join_all(
        from.into_iter()
            .map(|address| search_from(address, window, found.clone())),
    )
    .await;
}

/// A socket on `address` whose multicast leaves through the interface that has it.
fn socket(address: Ipv4Addr) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_multicast_if_v4(&address)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::from((address, 0)).into())?;
    UdpSocket::from_std(socket.into())
}

async fn search_from(address: Ipv4Addr, window: Duration, found: mpsc::Sender<(Ipv4Addr, Upnp)>) {
    let socket = match socket(address) {
        Ok(socket) => socket,
        Err(error) => {
            tracing::info!(%error, %address, "SSDP is not available");
            return;
        }
    };
    // Multicast over UDP gets lost: the search goes out a few times while listening.
    let mut resend = tokio::time::interval(window / 3);
    let mut searches = 0;
    let mut seen = HashSet::new();
    let mut lookups = tokio::task::JoinSet::new();
    let deadline = tokio::time::sleep(window);
    tokio::pin!(deadline);
    let mut buffer = [0; 2048];
    loop {
        tokio::select! {
            () = &mut deadline => break,
            _ = resend.tick(), if searches < 3 => {
                searches += 1;
                for target in ["ssdp:all", "upnp:rootdevice"] {
                    let _ = socket.send_to(search(target).as_bytes(), MULTICAST).await;
                }
            }
            received = socket.recv_from(&mut buffer) => {
                let Ok((length, from)) = received else { break };
                let SocketAddr::V4(from) = from else { continue };
                let ip = *from.ip();
                let Some(response) = http::parse(&buffer[..length]) else { continue };
                if !seen.insert(ip) {
                    continue;
                }
                let server = response.header("server").map(|server| http::clip(server, 80));
                let location = response.header("location").and_then(|url| location(url, ip));
                let found = found.clone();
                lookups.spawn(async move {
                    let mut upnp = match location {
                        Some((port, path)) => describe(ip, port, &path).await.unwrap_or_default(),
                        None => Upnp::default(),
                    };
                    upnp.server = server;
                    let _ = found.send((ip, upnp)).await;
                });
            }
        }
    }
    // Descriptions still loading get a moment to finish.
    let _ = tokio::time::timeout(DESCRIPTION_TIMEOUT, async {
        while lookups.join_next().await.is_some() {}
    })
    .await;
}

/// The port and path of a description at `url`, only when it lives on the device that
/// answered: a reply cannot send the scanner to some other host.
fn location(url: &str, from: Ipv4Addr) -> Option<(u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, port.parse().ok()?),
        None => (authority, 80),
    };
    (host.parse::<Ipv4Addr>().ok()? == from).then(|| (port, format!("/{path}")))
}

async fn describe(ip: Ipv4Addr, port: u16, path: &str) -> Option<Upnp> {
    let fetch = async {
        let mut stream = TcpStream::connect((ip, port)).await.ok()?;
        http::get(&mut stream, &format!("{ip}:{port}"), path).await
    };
    let response = tokio::time::timeout(DESCRIPTION_TIMEOUT, fetch)
        .await
        .ok()??;
    Some(parse_description(&response.text()))
}

pub fn parse_description(xml: &str) -> Upnp {
    Upnp {
        friendly_name: http::element(xml, "friendlyName"),
        manufacturer: http::element(xml, "manufacturer"),
        model: http::element(xml, "modelName"),
        device_type: http::element(xml, "deviceType").map(|kind| {
            // urn:schemas-upnp-org:device:MediaRenderer:1 → MediaRenderer
            kind.split(':').rev().nth(1).unwrap_or(&kind).to_owned()
        }),
        server: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptions_must_live_on_the_device() {
        let ip = Ipv4Addr::new(192, 168, 1, 5);
        assert_eq!(
            location("http://192.168.1.5:49152/desc.xml", ip),
            Some((49152, "/desc.xml".to_owned()))
        );
        assert_eq!(
            location("http://192.168.1.5/", ip),
            Some((80, "/".to_owned()))
        );
        assert_eq!(location("http://192.168.1.6:80/desc.xml", ip), None);
        assert_eq!(location("http://example.com/desc.xml", ip), None);
        assert_eq!(location("https://192.168.1.5/desc.xml", ip), None);
    }

    #[test]
    fn descriptions_name_the_root_device() {
        let xml = r"<?xml version='1.0'?><root><device>
            <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
            <friendlyName>Living Room</friendlyName>
            <manufacturer>Sonos, Inc.</manufacturer>
            <modelName>Sonos One</modelName></device></root>";
        let upnp = parse_description(xml);
        assert_eq!(upnp.friendly_name.as_deref(), Some("Living Room"));
        assert_eq!(upnp.manufacturer.as_deref(), Some("Sonos, Inc."));
        assert_eq!(upnp.model.as_deref(), Some("Sonos One"));
        assert_eq!(upnp.device_type.as_deref(), Some("MediaRenderer"));
    }

    #[tokio::test]
    async fn descriptions_are_fetched_from_the_device() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 512];
            let _ = socket.read(&mut request).await;
            let _ = socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\n\r\n<root><device><friendlyName>NAS</friendlyName></device></root>",
                )
                .await;
        });
        let upnp = describe(Ipv4Addr::LOCALHOST, port, "/desc.xml")
            .await
            .unwrap();
        assert_eq!(upnp.friendly_name.as_deref(), Some("NAS"));
    }

    #[tokio::test]
    async fn a_short_search_ends_on_time() {
        let (found, mut results) = mpsc::channel(8);
        let started = std::time::Instant::now();
        let mut from: Vec<Ipv4Addr> = crate::interfaces::networks()
            .iter()
            .map(|network| network.address)
            .collect();
        // Not this machine's, so its search cannot start and ends at once.
        from.push(Ipv4Addr::new(192, 0, 2, 1));
        discover(Duration::from_millis(200), from, found).await;
        assert!(started.elapsed() < DESCRIPTION_TIMEOUT + Duration::from_secs(2));
        while results.try_recv().is_ok() {}
    }

    #[tokio::test]
    async fn searches_leave_from_their_address() {
        let socket = socket(Ipv4Addr::LOCALHOST).unwrap();
        assert_eq!(
            socket.local_addr().unwrap().ip(),
            std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(
            socket2::SockRef::from(&socket).multicast_if_v4().unwrap(),
            Ipv4Addr::LOCALHOST
        );
    }

    #[test]
    fn searches_are_well_formed() {
        let request = search("ssdp:all");
        assert!(request.starts_with("M-SEARCH * HTTP/1.1\r\n"));
        assert!(request.ends_with("ST: ssdp:all\r\n\r\n"));
    }
}
