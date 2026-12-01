//! Finding out whether a host is there: ICMP echo ("ping") and TCP knocks, plus the kernel's
//! neighbour table for the hardware address.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use surge_ping::{Client, Config, ICMP, PingIdentifier, PingSequence};
use tokio::sync::Semaphore;

use crate::host::{Mac, Ping};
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

/// Sends pings over an unprivileged ICMP socket, which Linux allows for the groups in
/// `net.ipv4.ping_group_range`, so no root or capabilities are needed.
#[derive(Clone)]
pub struct Pinger {
    client: Option<Client>,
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
        let config = Config::builder()
            .kind(ICMP::V4)
            .sock_type_hint(socket2::Type::DGRAM)
            .build();
        let client = Client::new(&config)
            .inspect_err(|error| tracing::info!(%error, "ICMP is not available"))
            .ok();
        Self { client }
    }

    pub fn is_available(&self) -> bool {
        self.client.is_some()
    }

    /// Sends `count` pings one after another, each waiting up to `timeout`. `None` when ICMP is
    /// unavailable.
    pub async fn ping(&self, ip: Ipv4Addr, count: u8, timeout: Duration) -> Option<Ping> {
        let client = self.client.as_ref()?;
        let identifier = PingIdentifier(IDENTIFIER.fetch_add(1, Ordering::Relaxed));
        let mut pinger = client.pinger(IpAddr::V4(ip), identifier).await;
        pinger.timeout(timeout);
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

/// Knocks on [`KNOCK_PORTS`] at once: a host that accepts or refuses any of them is there.
/// Each attempt holds a permit of `sockets`, the scan's budget of open sockets.
pub async fn knock(ip: Ipv4Addr, timeout: Duration, sockets: &Semaphore) -> bool {
    knock_on(ip, &KNOCK_PORTS, timeout, sockets).await
}

async fn knock_on(ip: Ipv4Addr, ports: &[u16], timeout: Duration, sockets: &Semaphore) -> bool {
    let attempts = ports.iter().map(|&port| {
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
    futures::future::select_ok(attempts).await.is_ok()
}

/// The hardware addresses the kernel learned, from `/proc/net/arp`.
pub fn neighbours() -> Vec<(Ipv4Addr, Mac)> {
    std::fs::read_to_string("/proc/net/arp")
        .map(|table| parse_neighbours(&table))
        .unwrap_or_default()
}

/// The hardware address of `ip`, if the kernel knows it.
pub fn neighbour(ip: Ipv4Addr) -> Option<Mac> {
    neighbours()
        .into_iter()
        .find_map(|(address, mac)| (address == ip).then_some(mac))
}

fn parse_neighbours(table: &str) -> Vec<(Ipv4Addr, Mac)> {
    const COMPLETE: u32 = 0x2;
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let ip = fields.next()?.parse().ok()?;
            let _kind = fields.next()?;
            let flags = u32::from_str_radix(fields.next()?.trim_start_matches("0x"), 16).ok()?;
            let mac: Mac = fields.next()?.parse().ok()?;
            (flags & COMPLETE != 0 && !mac.is_zero()).then_some((ip, mac))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn neighbour_table_keeps_complete_entries() {
        let table = "IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         a4:91:b1:00:11:22     *        wlp0s20f3
192.168.1.9      0x1         0x0         00:00:00:00:00:00     *        wlp0s20f3
192.168.1.30     0x1         0x6         b8:27:eb:aa:bb:cc     *        eth0
garbage line
";
        let entries = parse_neighbours(table);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].0, Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(entries[1].1.to_string(), "b8:27:eb:aa:bb:cc");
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
        assert!(knock_on(Ipv4Addr::LOCALHOST, &[port], timeout, &Semaphore::new(4)).await);
        drop(listener);
        assert!(knock_on(Ipv4Addr::LOCALHOST, &[port], timeout, &Semaphore::new(4)).await);
    }

    #[tokio::test]
    async fn localhost_answers_pings_when_icmp_is_allowed() {
        let pinger = Pinger::new();
        let Some(ping) = pinger
            .ping(Ipv4Addr::LOCALHOST, 2, Duration::from_secs(1))
            .await
        else {
            return;
        };
        assert_eq!(ping.sent, 2);
        assert!(ping.received > 0);
    }
}
