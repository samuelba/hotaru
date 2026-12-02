//! Finding IPv6 devices on a link. A /64 is far too large to sweep, so Hotaru asks every device
//! at once: an echo request to the all-nodes multicast address `ff02::1`. It goes out from each
//! of the link's addresses, so devices answer from their link-local and their global addresses.
//!
//! Host firewalls often drop the answers, which do not look like replies to a request sent to a
//! multicast address. Devices still have to find this machine to answer, though, and that
//! leaves them freshly in the kernel's neighbour table, which Hotaru reads as well.

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddrV6};
use std::time::Duration;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::UdpSocket;

use crate::interfaces::Link;
use crate::neighbours::{self, Arp};

const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
const ECHO_REQUEST: u8 = 128;
const ECHO_REPLY: u8 = 129;
/// Multicast echoes get lost like any datagram, so they go out this many times.
const ROUNDS: u32 = 2;
/// Neighbour entries this fresh after the echoes were stirred by them.
const STIRRED: Duration = Duration::from_secs(1);

/// The IPv6 devices on `links` that answered within `window`, leaving out this machine.
pub async fn ask(links: &[Link], window: Duration) -> Vec<Ipv6Addr> {
    let answered = futures::future::join_all(links.iter().map(|link| echo_replies(link, window)))
        .await
        .concat();
    let table = neighbours::table();
    let stirred = links
        .iter()
        .flat_map(|link| stirred(&table, link.index, window + STIRRED));
    let own: HashSet<Ipv6Addr> = links
        .iter()
        .flat_map(|link| link.ipv6.iter().map(|(address, _)| *address))
        .collect();
    let mut found: Vec<Ipv6Addr> = answered
        .into_iter()
        .chain(stirred)
        .filter(|address| !own.contains(address))
        .collect();
    found.sort_unstable();
    found.dedup();
    found
}

/// The addresses that answered the echoes on `link` within `window`.
async fn echo_replies(link: &Link, window: Duration) -> Vec<Ipv6Addr> {
    let sockets: Vec<UdpSocket> = link
        .ipv6
        .iter()
        .filter_map(|(source, _)| {
            open(*source, link.index)
                .inspect_err(
                    |error| tracing::debug!(%error, %source, "cannot ask for IPv6 neighbours"),
                )
                .ok()
        })
        .collect();
    let destination = SocketAddrV6::new(ALL_NODES, 0, 0, link.index);
    let listen = futures::future::join_all(sockets.iter().map(|socket| async {
        let mut found = Vec::new();
        let _ = tokio::time::timeout(window, async {
            for round in 0..ROUNDS {
                let _ = socket.send_to(&echo(round), destination).await;
                let _ = tokio::time::timeout(window / ROUNDS, receive(socket, &mut found)).await;
            }
        })
        .await;
        found
    }));
    let found = on_link(link, listen.await.into_iter().flatten());
    crate::scope::remember_all(found.iter().map(|address| (*address, link.index)));
    found
}

/// The replies that come from the link itself: link-local sources, which cannot be routed, and
/// addresses in its subnets. Any other source is forged or far away, and not a neighbour.
fn on_link(link: &Link, replies: impl IntoIterator<Item = Ipv6Addr>) -> Vec<Ipv6Addr> {
    replies
        .into_iter()
        .filter(|address| address.is_unicast_link_local() || link.has(*address))
        .collect()
}

/// The IPv6 neighbours the kernel remembers on `links`. They may be long gone, so they are
/// claims to check, not answers.
pub fn remembered(links: &[Link]) -> Vec<Ipv6Addr> {
    neighbours::table()
        .into_iter()
        .filter(|entry| {
            entry.arp != Arp::Silent && links.iter().any(|link| link.index == entry.interface)
        })
        .filter_map(|entry| match entry.ip {
            IpAddr::V6(address) => Some(address),
            IpAddr::V4(_) => None,
        })
        .collect()
}

/// The IPv6 neighbours on the link with index `interface` that answered within `fresh`, or that
/// the kernel confirmed recently enough to call reachable.
fn stirred(
    table: &[neighbours::Neighbour],
    interface: u32,
    fresh: Duration,
) -> impl Iterator<Item = Ipv6Addr> + '_ {
    table
        .iter()
        .filter(move |entry| {
            entry.interface == interface
                && (entry.arp == Arp::Answered
                    || entry.arp == Arp::Pending
                        && entry.quiet_for.is_some_and(|quiet| quiet <= fresh))
        })
        .filter_map(|entry| match entry.ip {
            IpAddr::V6(address) => Some(address),
            IpAddr::V4(_) => None,
        })
}

/// An unprivileged `ICMPv6` socket, which reads and writes like a UDP one.
fn open(source: Ipv6Addr, index: u32) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::ICMPV6))?;
    socket.set_nonblocking(true)?;
    socket.set_multicast_if_v6(index)?;
    socket.set_multicast_loop_v6(false)?;
    let scope = if source.is_unicast_link_local() {
        index
    } else {
        0
    };
    socket.bind(&SockAddr::from(SocketAddrV6::new(source, 0, 0, scope)))?;
    UdpSocket::from_std(socket.into())
}

/// An echo request; the kernel fills in the identifier and the checksum.
fn echo(sequence: u32) -> [u8; 8] {
    let [.., high, low] = sequence.to_be_bytes();
    [ECHO_REQUEST, 0, 0, 0, 0, 0, high, low]
}

/// Collects the sources of echo replies until the caller stops waiting.
async fn receive(socket: &UdpSocket, found: &mut Vec<Ipv6Addr>) {
    let mut buffer = [0; 1500];
    loop {
        match socket.recv_from(&mut buffer).await {
            Ok((length, from)) => {
                if is_reply(&buffer[..length])
                    && let IpAddr::V6(from) = from.ip()
                {
                    found.push(from);
                }
            }
            Err(error) => {
                tracing::debug!(%error, "IPv6 neighbour replies stopped");
                return;
            }
        }
    }
}

fn is_reply(packet: &[u8]) -> bool {
    packet.first() == Some(&ECHO_REPLY)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::interfaces;

    #[test]
    fn neighbours_stirred_by_the_echo_count_as_answers() {
        let entry = |ip: &str, arp, interface, quiet: u64| neighbours::Neighbour {
            ip: ip.parse().unwrap(),
            mac: crate::Mac([2; 6]),
            arp,
            interface,
            quiet_for: Some(Duration::from_secs(quiet)),
        };
        let table = [
            entry("fe80::1", Arp::Answered, 2, 20),
            entry("fe80::2", Arp::Pending, 2, 1),
            entry("fe80::3", Arp::Pending, 2, 600),
            entry("fe80::4", Arp::Answered, 9, 1),
            entry("10.0.0.5", Arp::Answered, 2, 1),
            entry("fe80::6", Arp::Silent, 2, 1),
        ];
        let found: Vec<_> = stirred(&table, 2, Duration::from_secs(3)).collect();
        assert_eq!(
            found,
            [
                "fe80::1".parse::<Ipv6Addr>().unwrap(),
                "fe80::2".parse().unwrap()
            ]
        );
    }

    #[test]
    fn replies_from_off_the_link_are_ignored() {
        let link = Link {
            index: 3,
            mac: None,
            ipv4: Vec::new(),
            ipv6: vec![("2001:db8:1::42".parse().unwrap(), 64)],
            gateway: None,
        };
        let replies = ["fe80::9", "2001:db8:1::9", "2001:4860:4860::8888"]
            .map(|address| address.parse::<Ipv6Addr>().unwrap());
        assert_eq!(on_link(&link, replies), replies[..2]);
    }

    #[test]
    fn echo_requests_count_their_rounds() {
        assert_eq!(echo(1), [128, 0, 0, 0, 0, 0, 0, 1]);
        assert!(is_reply(&[129, 0, 0, 0]));
        assert!(!is_reply(&echo(0)));
        assert!(!is_reply(&[]));
    }

    #[tokio::test]
    async fn asking_every_link_ends_on_time() {
        let links = interfaces::links();
        let found = tokio::time::timeout(
            Duration::from_secs(5),
            ask(&links, Duration::from_millis(300)),
        )
        .await
        .unwrap();
        let own = |address: &Ipv6Addr| {
            links
                .iter()
                .any(|link| link.ipv6.iter().any(|(own, _)| own == address))
        };
        assert!(!found.iter().any(own));
    }
}
