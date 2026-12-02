//! Finding out whether a host is there: ICMP echo ("ping") and TCP and UDP knocks.

use std::future::Future;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use surge_ping::{Client, Config, ICMP, PingIdentifier, PingSequence};
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;

use crate::host::Ping;
use crate::ports::{self, PortState};

/// Ports that most hosts answer on, open or closed, when they ignore pings.
pub const KNOCK_PORTS: [u16; 7] = [80, 443, 22, 445, 139, 3389, 62078];

/// How to tell whether a host is there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum Method {
    Icmp,
    Tcp,
    /// Both at once: a host counts as there when either answers.
    #[default]
    Both,
}

impl Method {
    pub const ALL: [Method; 3] = [Method::Both, Method::Icmp, Method::Tcp];

    pub fn uses_icmp(self) -> bool {
        matches!(self, Method::Icmp | Method::Both)
    }

    pub fn uses_tcp(self) -> bool {
        matches!(self, Method::Tcp | Method::Both)
    }
}

impl std::fmt::Display for Method {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Method::Icmp => "Ping (ICMP)",
            Method::Tcp => "TCP knock",
            Method::Both => "Ping and TCP",
        })
    }
}

/// Lets every user send unprivileged pings, now and after a restart.
pub const ALLOW_PINGS: &str = "echo 'net.ipv4.ping_group_range = 0 2147483647' | sudo tee /etc/sysctl.d/60-ping-group.conf\nsudo sysctl --system";

/// Sends pings over unprivileged ICMP and `ICMPv6` sockets, which Linux allows for the groups in
/// `net.ipv4.ping_group_range`, so no root or capabilities are needed.
#[derive(Clone)]
pub struct Pinger {
    v4: Option<Client>,
    v6: Option<Client>,
}

impl std::fmt::Debug for Pinger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pinger")
            .field("available", &self.is_available())
            .finish()
    }
}

static IDENTIFIER: AtomicU16 = AtomicU16::new(1);

impl Pinger {
    /// Must run inside a tokio runtime.
    pub fn new() -> Self {
        let client = |kind| {
            let config = Config::builder()
                .kind(kind)
                .sock_type_hint(socket2::Type::DGRAM)
                .build();
            Client::new(&config)
                .inspect_err(|error| tracing::info!(%error, ?kind, "ICMP is not available"))
                .ok()
        };
        Self {
            v4: client(ICMP::V4),
            v6: client(ICMP::V6),
        }
    }

    /// Whether IPv4 pings can be sent; IPv6 ones fall back to TCP knocks on their own.
    pub fn is_available(&self) -> bool {
        self.v4.is_some()
    }

    /// Sends `count` pings one after another, each waiting up to `timeout`. `None` when ICMP is
    /// unavailable.
    pub async fn ping(&self, ip: IpAddr, count: u8, timeout: Duration) -> Option<Ping> {
        let client = match ip {
            IpAddr::V4(_) => self.v4.as_ref()?,
            IpAddr::V6(_) => self.v6.as_ref()?,
        };
        let identifier = PingIdentifier(IDENTIFIER.fetch_add(1, Ordering::Relaxed));
        let mut pinger = client.pinger(ip, identifier).await;
        pinger.timeout(timeout);
        if let IpAddr::V6(address) = ip {
            pinger.scope_id(crate::scope::of(address));
        }
        let mut times = Vec::new();
        let mut ttl = None;
        for sequence in 0..count {
            if let Ok((packet, rtt)) = pinger
                .ping(PingSequence(u16::from(sequence)), &[0; 16])
                .await
            {
                if let surge_ping::IcmpPacket::V4(packet) = packet {
                    ttl = ttl.or(packet.get_ttl());
                }
                times.push(rtt.as_secs_f32() * 1000.0);
            }
        }
        Some(stats(count, &times, ttl))
    }
}

impl Default for Pinger {
    fn default() -> Self {
        Self::new()
    }
}

fn stats(sent: u8, times: &[f32], ttl: Option<u8>) -> Ping {
    let received = u8::try_from(times.len()).unwrap_or(u8::MAX);
    if times.is_empty() {
        return Ping {
            sent,
            received,
            ttl,
            ..Ping::default()
        };
    }
    #[allow(clippy::cast_precision_loss)]
    let average = times.iter().sum::<f32>() / times.len() as f32;
    Ping {
        sent,
        received,
        rtt_ms: average,
        min_ms: times.iter().copied().fold(f32::INFINITY, f32::min),
        max_ms: times.iter().copied().fold(0.0, f32::max),
        ttl,
    }
}

/// Knocks on [`KNOCK_PORTS`] over TCP and on [`UDP_KNOCK_PORT`] at once: a host that accepts or
/// refuses any of them is there. Each attempt holds a permit of `sockets`, the scan's budget of
/// open sockets.
pub async fn knock(ip: IpAddr, timeout: Duration, sockets: &Semaphore) -> bool {
    knock_on(ip, &KNOCK_PORTS, UDP_KNOCK_PORT, timeout, sockets).await
}

/// A UDP port that hardly anything listens on, so hosts answer with ICMP port unreachable.
pub const UDP_KNOCK_PORT: u16 = 40125;

type Attempt<'a> = Pin<Box<dyn Future<Output = Result<(), ()>> + Send + 'a>>;

async fn knock_on(
    ip: IpAddr,
    ports: &[u16],
    udp_port: u16,
    timeout: Duration,
    sockets: &Semaphore,
) -> bool {
    let tcp = ports.iter().map(|&port| -> Attempt<'_> {
        Box::pin(async move {
            let Ok(_permit) = sockets.acquire().await else {
                return Err(());
            };
            match ports::probe(ip, port, timeout).await {
                PortState::Open | PortState::Closed => Ok(()),
                PortState::Filtered | PortState::Unreachable => Err(()),
            }
        })
    });
    let udp: Attempt<'_> = Box::pin(async move {
        let Ok(_permit) = sockets.acquire().await else {
            return Err(());
        };
        if udp_knock(ip, udp_port, timeout).await {
            Ok(())
        } else {
            Err(())
        }
    });
    futures::future::select_ok(tcp.chain(std::iter::once(udp)))
        .await
        .is_ok()
}

/// Sends an empty datagram to `port`. The host's ICMP port unreachable comes back to an
/// unprivileged program as a refused connection on the connected socket.
async fn udp_knock(ip: IpAddr, port: u16, timeout: Duration) -> bool {
    let local: SocketAddr = match ip {
        IpAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        IpAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let exchange = async {
        let socket = UdpSocket::bind(local).await?;
        socket.connect(crate::scope::socket(ip, port)).await?;
        socket.send(&[]).await?;
        socket.recv(&mut [0; 1]).await
    };
    match tokio::time::timeout(timeout, exchange).await {
        Ok(Ok(_)) => true,
        Ok(Err(error)) => error.kind() == ErrorKind::ConnectionRefused,
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    /// A bound UDP port that never answers, so a knock learns nothing from it.
    async fn silent_udp(ip: IpAddr) -> (UdpSocket, u16) {
        let socket = UdpSocket::bind((ip, 0)).await.unwrap();
        let port = socket.local_addr().unwrap().port();
        (socket, port)
    }

    #[test]
    fn stats_summarise_round_trips() {
        let ping = stats(3, &[1.0, 3.0], Some(64));
        assert_eq!((ping.sent, ping.received, ping.ttl), (3, 2, Some(64)));
        assert!((ping.rtt_ms - 2.0).abs() < f32::EPSILON);
        assert!((ping.min_ms - 1.0).abs() < f32::EPSILON);
        assert!((ping.max_ms - 3.0).abs() < f32::EPSILON);
        let silent = stats(2, &[], None);
        assert_eq!(silent.received, 0);
        assert!((silent.loss() - 1.0).abs() < f32::EPSILON);
    }

    #[tokio::test]
    async fn a_listening_or_refusing_host_answers_a_knock() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let timeout = Duration::from_secs(2);
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let (_udp, silent) = silent_udp(ip).await;
        assert!(knock_on(ip, &[port], silent, timeout, &Semaphore::new(4)).await);
        drop(listener);
        assert!(knock_on(ip, &[port], silent, timeout, &Semaphore::new(4)).await);
    }

    #[tokio::test]
    async fn a_closed_udp_port_answers_a_knock() {
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let (udp, closed) = silent_udp(ip).await;
        drop(udp);
        assert!(knock_on(ip, &[], closed, Duration::from_secs(2), &Semaphore::new(4)).await);
    }

    #[tokio::test]
    async fn a_silent_udp_port_does_not_answer_a_knock() {
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let (_udp, silent) = silent_udp(ip).await;
        let timeout = Duration::from_millis(200);
        assert!(!knock_on(ip, &[], silent, timeout, &Semaphore::new(4)).await);
    }

    #[tokio::test]
    async fn ipv6_hosts_answer_knocks() {
        let Ok(listener) = TcpListener::bind("[::1]:0").await else {
            return;
        };
        let port = listener.local_addr().unwrap().port();
        let ip = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let (_udp, silent) = silent_udp(ip).await;
        let timeout = Duration::from_secs(2);
        assert!(knock_on(ip, &[port], silent, timeout, &Semaphore::new(4)).await);
        let (udp, closed) = silent_udp(ip).await;
        drop(udp);
        assert!(knock_on(ip, &[], closed, timeout, &Semaphore::new(4)).await);
    }

    #[tokio::test]
    async fn localhost_answers_pings_when_icmp_is_allowed() {
        let pinger = Pinger::new();
        for ip in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            let Some(ping) = pinger.ping(ip, 2, Duration::from_secs(1)).await else {
                continue;
            };
            assert_eq!(ping.sent, 2);
            assert!(ping.received > 0, "{ip} did not answer");
        }
    }
}
