//! The kernel's neighbour tables (ARP for IPv4, NDP for IPv6), read over netlink. Their entries
//! outlive the hosts they describe, so only an entry the kernel confirmed recently tells that a
//! host is there.

use std::io;
use std::net::IpAddr;
use std::time::Duration;

use netlink_packet_core::{NLM_F_DUMP, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload};
use netlink_packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourCacheInfo, NeighbourMessage, NeighbourState,
};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};

use crate::host::Mac;

/// What an entry tells about the host behind it, from least to most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Arp {
    /// Failed, incomplete, or set by hand.
    Silent,
    /// Known from before and not confirmed since; the kernel checks it again once traffic flows.
    Pending,
    /// The host answered within the last half minute or so.
    Answered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Neighbour {
    pub ip: IpAddr,
    pub mac: Mac,
    pub arp: Arp,
    /// The index of the interface the entry belongs to.
    pub interface: u32,
    /// How long ago the kernel last heard from the host or changed the entry.
    pub quiet_for: Option<Duration>,
}

/// The kernel counts the ages of entries in these ticks a second (`USER_HZ`).
const TICKS: u32 = 100;

/// The IPv4 and IPv6 entries the kernel holds, or none when it cannot be asked.
pub fn table() -> Vec<Neighbour> {
    let entries: Vec<Neighbour> = match dump() {
        Ok(messages) => messages.iter().filter_map(neighbour).collect(),
        Err(error) => {
            tracing::debug!(%error, "cannot read the neighbour table");
            return Vec::new();
        }
    };
    crate::scope::remember_all(entries.iter().filter_map(|entry| match entry.ip {
        IpAddr::V6(address) => Some((address, entry.interface)),
        IpAddr::V4(_) => None,
    }));
    entries
}

/// The most telling entry for `ip`; a host can have one per interface.
pub fn lookup(table: &[Neighbour], ip: IpAddr) -> Option<Neighbour> {
    table
        .iter()
        .filter(|entry| entry.ip == ip)
        .max_by_key(|entry| entry.arp)
        .copied()
}

fn neighbour(message: &NeighbourMessage) -> Option<Neighbour> {
    let mut ip = None;
    let mut mac = None;
    let mut quiet_for = None;
    for attribute in &message.attributes {
        match attribute {
            NeighbourAttribute::Destination(NeighbourAddress::Inet(address)) => {
                ip = Some(IpAddr::V4(*address));
            }
            NeighbourAttribute::Destination(NeighbourAddress::Inet6(address)) => {
                ip = Some(IpAddr::V6(*address));
            }
            NeighbourAttribute::LinkLayerAddress(bytes) => {
                mac = <[u8; 6]>::try_from(bytes.as_slice()).ok().map(Mac);
            }
            NeighbourAttribute::CacheInfo(info) => quiet_for = Some(quiet(info)),
            _ => {}
        }
    }
    let arp = match message.header.state {
        NeighbourState::Reachable => Arp::Answered,
        NeighbourState::Stale | NeighbourState::Delay | NeighbourState::Probe => Arp::Pending,
        _ => Arp::Silent,
    };
    let mac = mac.filter(|mac| !mac.is_zero())?;
    Some(Neighbour {
        ip: ip?,
        mac,
        arp,
        interface: message.header.ifindex,
        quiet_for,
    })
}

fn quiet(info: &NeighbourCacheInfo) -> Duration {
    let ticks = info.confirmed.min(info.updated);
    Duration::from_millis(u64::from(ticks) * 1000 / u64::from(TICKS))
}

/// Both tables at once: an unspecified family asks for every family.
fn dump() -> io::Result<Vec<NeighbourMessage>> {
    let mut socket = Socket::new(NETLINK_ROUTE)?;
    socket.bind_auto()?;
    socket.connect(&SocketAddr::new(0, 0))?;
    let mut request = NeighbourMessage::default();
    request.header.family = AddressFamily::Unspec;
    let mut message = NetlinkMessage::from(RouteNetlinkMessage::GetNeighbour(request));
    message.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    message.finalize();
    let mut buffer = vec![0; message.buffer_len()];
    message.serialize(&mut buffer);
    socket.send(&buffer, 0)?;

    let mut entries = Vec::new();
    loop {
        let (datagram, _) = socket.recv_from_full()?;
        if read_datagram(&datagram, &mut entries)? {
            return Ok(entries);
        }
    }
}

/// Collects the entries of one datagram; true once the dump is done.
fn read_datagram(mut datagram: &[u8], entries: &mut Vec<NeighbourMessage>) -> io::Result<bool> {
    while datagram.len() >= 4 {
        let length = u32::from_ne_bytes([datagram[0], datagram[1], datagram[2], datagram[3]]);
        let length = usize::try_from(length).unwrap_or(usize::MAX);
        let message = datagram
            .get(..length)
            .filter(|_| length > 0)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "truncated netlink message")
            })?;
        let message = NetlinkMessage::<RouteNetlinkMessage>::deserialize(message)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        match message.payload {
            NetlinkPayload::Done(_) => return Ok(true),
            NetlinkPayload::Error(error) if error.code.is_some() => {
                return Err(io::Error::other(error.to_string()));
            }
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(entry)) => {
                entries.push(entry);
            }
            _ => {}
        }
        datagram = datagram
            .get(length.next_multiple_of(4)..)
            .unwrap_or_default();
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use netlink_packet_core::{DoneMessage, NetlinkHeader};

    use super::*;

    fn message(ip: [u8; 4], mac: Option<[u8; 6]>, state: NeighbourState) -> NeighbourMessage {
        message_for(IpAddr::from(ip), mac, state)
    }

    fn message_for(ip: IpAddr, mac: Option<[u8; 6]>, state: NeighbourState) -> NeighbourMessage {
        let mut message = NeighbourMessage::default();
        message.header.state = state;
        let destination = match ip {
            IpAddr::V4(address) => {
                message.header.family = AddressFamily::Inet;
                NeighbourAddress::Inet(address)
            }
            IpAddr::V6(address) => {
                message.header.family = AddressFamily::Inet6;
                NeighbourAddress::Inet6(address)
            }
        };
        message
            .attributes
            .push(NeighbourAttribute::Destination(destination));
        if let Some(mac) = mac {
            message
                .attributes
                .push(NeighbourAttribute::LinkLayerAddress(mac.to_vec()));
        }
        message
    }

    fn cache_info(confirmed: u32, used: u32, updated: u32) -> NeighbourCacheInfo {
        let bytes: Vec<u8> = [confirmed, used, updated, 1]
            .iter()
            .flat_map(|value| value.to_ne_bytes())
            .collect();
        NeighbourCacheInfo::parse(&bytes).unwrap()
    }

    fn entry(last: u8, arp: Arp) -> Neighbour {
        Neighbour {
            ip: Ipv4Addr::new(10, 0, 0, last).into(),
            mac: Mac([0, 0, 0, 0, 0, last]),
            arp,
            interface: 2,
            quiet_for: None,
        }
    }

    #[test]
    fn only_recently_confirmed_entries_tell_a_host_is_there() {
        let mac = Some([1, 2, 3, 4, 5, 6]);
        let arp = |state| neighbour(&message([10, 0, 0, 1], mac, state)).map(|entry| entry.arp);
        assert_eq!(arp(NeighbourState::Reachable), Some(Arp::Answered));
        assert_eq!(arp(NeighbourState::Stale), Some(Arp::Pending));
        assert_eq!(arp(NeighbourState::Delay), Some(Arp::Pending));
        assert_eq!(arp(NeighbourState::Probe), Some(Arp::Pending));
        assert_eq!(arp(NeighbourState::Permanent), Some(Arp::Silent));
    }

    #[test]
    fn entries_without_a_hardware_address_are_skipped() {
        assert_eq!(
            neighbour(&message([10, 0, 0, 1], None, NeighbourState::Incomplete)),
            None
        );
        assert_eq!(
            neighbour(&message(
                [10, 0, 0, 1],
                Some([0; 6]),
                NeighbourState::Failed
            )),
            None
        );
        let found = neighbour(&message(
            [10, 0, 0, 1],
            Some([1; 6]),
            NeighbourState::Reachable,
        ));
        assert_eq!(found.map(|entry| entry.mac), Some(Mac([1; 6])));
    }

    #[test]
    fn the_most_telling_entry_wins_across_interfaces() {
        let table = [
            entry(1, Arp::Pending),
            entry(1, Arp::Answered),
            entry(2, Arp::Silent),
        ];
        assert_eq!(
            lookup(&table, Ipv4Addr::new(10, 0, 0, 1).into()).map(|entry| entry.arp),
            Some(Arp::Answered)
        );
        assert_eq!(lookup(&table, Ipv4Addr::new(10, 0, 0, 3).into()), None);
    }

    #[test]
    fn ipv6_entries_are_read_like_ipv4_ones() {
        let ip = IpAddr::V6("fe80::1".parse::<Ipv6Addr>().unwrap());
        let mut message = message_for(ip, Some([2; 6]), NeighbourState::Delay);
        message.header.ifindex = 3;
        message
            .attributes
            .push(NeighbourAttribute::CacheInfo(cache_info(6200, 0, 150)));
        assert_eq!(
            neighbour(&message),
            Some(Neighbour {
                ip,
                mac: Mac([2; 6]),
                arp: Arp::Pending,
                interface: 3,
                quiet_for: Some(Duration::from_millis(1500)),
            })
        );
    }

    #[test]
    fn a_dump_reads_until_done() {
        let serialize = |payload| {
            let mut message = NetlinkMessage::new(NetlinkHeader::default(), payload);
            message.finalize();
            let mut bytes = vec![0; message.buffer_len()];
            message.serialize(&mut bytes);
            bytes
        };
        let new = |state| {
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(message(
                [10, 0, 0, 1],
                Some([1; 6]),
                state,
            )))
        };
        let mut datagram = serialize(new(NeighbourState::Reachable));
        datagram.extend(serialize(new(NeighbourState::Stale)));
        let mut entries = Vec::new();
        assert!(!read_datagram(&datagram, &mut entries).unwrap());
        assert_eq!(entries.len(), 2);
        let done = serialize(NetlinkPayload::Done(DoneMessage::default()));
        assert!(read_datagram(&done, &mut entries).unwrap());
        assert!(read_datagram(&datagram[..10], &mut entries).is_err());
    }

    #[test]
    fn the_kernel_table_can_be_read() {
        assert!(dump().is_ok());
    }
}
