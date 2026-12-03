//! The networks this machine sits on, to offer them as scan targets.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteScope, RouteType,
};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use serde::{Deserialize, Serialize};

use crate::dns_servers::DnsServers;
use crate::host::{Ipv6Scope, Mac};
use crate::targets::{Target, Targets};

/// One IPv4 network of one interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Network {
    pub interface: String,
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub mac: Option<Mac>,
    pub gateway: Option<Ipv4Addr>,
    #[serde(default)]
    pub dns: Vec<IpAddr>,
    pub wireless: bool,
}

impl Network {
    /// The whole subnet, capped at a /16 so a huge corporate network stays scannable.
    pub fn target(&self) -> Target {
        let prefix = self.prefix.max(16);
        let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
        Target::Cidr {
            network: Ipv4Addr::from_bits(self.address.to_bits() & mask).into(),
            prefix,
        }
    }

    pub fn targets(&self) -> Targets {
        Targets(vec![self.target()])
    }

    /// Whether a scan of `targets` reaches into this network.
    pub fn covered_by(&self, targets: &Targets) -> bool {
        targets.overlaps(IpAddr::V4(self.address), self.prefix)
    }
}

/// The interfaces that are up, leaving out loopback.
fn up_interfaces() -> Vec<netdev::Interface> {
    netdev::get_interfaces()
        .into_iter()
        .filter(|interface| interface.is_up() && !interface.is_loopback())
        .collect()
}

fn mac_of(interface: &netdev::Interface) -> Option<Mac> {
    interface
        .mac_addr
        .map(|mac| Mac(mac.octets()))
        .filter(|mac| !mac.is_zero())
}

/// The machine's IPv4 networks that are up, leaving out loopback. An address without a subnet
/// of its own, as a `WireGuard` or point-to-point link has, takes the subnet routed through its
/// interface, and is left out without one. The one with the default route comes first.
pub fn networks() -> Vec<Network> {
    networks_of(&up_interfaces(), &link_routes(), &DnsServers::read())
}

/// The interfaces that are up and have IPv6, leaving out loopback.
pub fn links() -> Vec<Link> {
    links_of(&up_interfaces())
}

fn networks_of(
    interfaces: &[netdev::Interface],
    routes: &[LinkRoute],
    dns: &DnsServers,
) -> Vec<Network> {
    let default = netdev::get_default_interface()
        .ok()
        .map(|interface| interface.index);
    let mut networks: Vec<(bool, Network)> = interfaces
        .iter()
        .flat_map(|interface| {
            let gateway = interface
                .gateway
                .as_ref()
                .and_then(|gateway| gateway.ipv4.first().copied());
            let mac = mac_of(interface);
            let wireless = interface.if_type == netdev::prelude::InterfaceType::Wireless80211
                || interface.name.starts_with("wl");
            let is_default = Some(interface.index) == default;
            let dns = dns.of(interface.index, is_default);
            interface
                .ipv4
                .iter()
                .filter(|net| !net.addr().is_link_local())
                .filter_map(move |net| {
                    let prefix = subnet(interface.index, net.addr(), net.prefix_len(), routes)?;
                    Some((
                        is_default,
                        Network {
                            interface: interface.name.clone(),
                            address: net.addr(),
                            prefix,
                            mac,
                            gateway,
                            dns: dns.clone(),
                            wireless,
                        },
                    ))
                })
        })
        .collect();
    networks.sort_by_key(|(is_default, network)| (!is_default, network.interface.clone()));
    networks.into_iter().map(|(_, network)| network).collect()
}

/// Routes wider than this send traffic through a tunnel rather than name a network behind it.
const WIDEST_ROUTE: u8 = 8;

/// The prefix of the subnet `address` sits on: its own, or for a /31 or /32 the narrowest route
/// in the main table that reaches it straight through `interface`. None without either.
fn subnet(interface: u32, address: Ipv4Addr, prefix: u8, routes: &[LinkRoute]) -> Option<u8> {
    if prefix < 31 {
        return Some(prefix);
    }
    routes
        .iter()
        .filter(|route| {
            route.interface == interface
                && (WIDEST_ROUTE..31).contains(&route.prefix)
                && crate::targets::in_subnet(address.into(), route.network.into(), route.prefix)
        })
        .map(|route| route.prefix)
        .max()
}

/// An IPv4 subnet the main table sends straight out of an interface, with no gateway between.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LinkRoute {
    interface: u32,
    network: Ipv4Addr,
    prefix: u8,
}

fn link_routes() -> Vec<LinkRoute> {
    let mut request = RouteMessage::default();
    request.header.address_family = AddressFamily::Inet;
    match crate::netlink::dump(RouteNetlinkMessage::GetRoute(request)) {
        Ok(entries) => entries
            .iter()
            .filter_map(|entry| match entry {
                RouteNetlinkMessage::NewRoute(route) => link_route(route),
                _ => None,
            })
            .collect(),
        Err(error) => {
            tracing::debug!(%error, "cannot read the routes");
            Vec::new()
        }
    }
}

fn link_route(message: &RouteMessage) -> Option<LinkRoute> {
    let header = &message.header;
    if header.kind != RouteType::Unicast || header.scope != RouteScope::Link {
        return None;
    }
    let mut table = u32::from(header.table);
    let mut network = None;
    let mut interface = None;
    for attribute in &message.attributes {
        match attribute {
            RouteAttribute::Table(id) => table = *id,
            RouteAttribute::Destination(RouteAddress::Inet(address)) => network = Some(*address),
            RouteAttribute::Oif(index) => interface = Some(*index),
            _ => {}
        }
    }
    (table == u32::from(RouteHeader::RT_TABLE_MAIN)).then_some(LinkRoute {
        interface: interface?,
        network: network?,
        prefix: header.destination_prefix_length,
    })
}

/// One interface as IPv6 neighbour discovery sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub index: u32,
    pub mac: Option<Mac>,
    pub ipv4: Vec<(Ipv4Addr, u8)>,
    /// Its IPv6 addresses that are not deprecated, widest first.
    pub ipv6: Vec<(Ipv6Addr, u8)>,
    pub gateway: Option<Ipv6Addr>,
}

impl Link {
    /// Whether a scan of `targets` covers this link: one of its networks overlaps them.
    pub fn covered_by(&self, targets: &Targets) -> bool {
        let ipv4 = self
            .ipv4
            .iter()
            .map(|(address, prefix)| (IpAddr::V4(*address), *prefix));
        let ipv6 = self
            .ipv6
            .iter()
            .filter(|(address, _)| !address.is_unicast_link_local())
            .map(|(address, prefix)| (IpAddr::V6(*address), *prefix));
        ipv4.chain(ipv6)
            .any(|(address, prefix)| targets.overlaps(address, prefix))
    }

    /// Whether `address` is on this link: link-local and given or met here, or in one of its
    /// subnets.
    pub fn has(&self, address: Ipv6Addr) -> bool {
        if address.is_unicast_link_local() {
            return crate::scope::known(address) == Some(self.index);
        }
        self.ipv6.iter().any(|(own, prefix)| {
            !own.is_unicast_link_local()
                && crate::targets::in_subnet(address.into(), (*own).into(), *prefix)
        })
    }
}

fn links_of(interfaces: &[netdev::Interface]) -> Vec<Link> {
    interfaces
        .iter()
        .filter_map(|interface| {
            let flags = interface
                .ipv6_addr_flags
                .iter()
                .map(Some)
                .chain(std::iter::repeat(None));
            let mut ipv6: Vec<(Ipv6Addr, u8)> = interface
                .ipv6
                .iter()
                .zip(flags)
                .filter(|(_, flags)| flags.is_none_or(|flags| !flags.deprecated))
                .map(|(net, _)| (net.addr(), net.prefix_len()))
                .collect();
            ipv6.sort_by_key(|(address, _)| Ipv6Scope::rank(address));
            ipv6.first()?;
            Some(Link {
                index: interface.index,
                mac: mac_of(interface),
                ipv4: interface
                    .ipv4
                    .iter()
                    .map(|net| (net.addr(), net.prefix_len()))
                    .collect(),
                gateway: interface
                    .gateway
                    .as_ref()
                    .and_then(|gateway| gateway.ipv6.first().copied()),
                ipv6,
            })
        })
        .collect()
}

/// The netlink groups that announce interfaces, IPv4 addresses and IPv4 routes coming and going
/// (`RTMGRP_LINK`, `RTMGRP_IPV4_IFADDR` and `RTMGRP_IPV4_ROUTE`).
const CHANGE_GROUPS: u32 = 0x1 | 0x10 | 0x40;

/// Hears the kernel announce changes to the interfaces, their IPv4 addresses and the IPv4
/// routes: a cable plugged in, another Wi-Fi joined, a new lease, a VPN coming up.
#[derive(Debug)]
pub struct Changes(Socket);

impl Changes {
    pub fn new() -> io::Result<Self> {
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        socket.bind(&SocketAddr::new(0, CHANGE_GROUPS))?;
        Ok(Self(socket))
    }

    /// Blocks until the kernel announces a change. A burst of announcements can overflow the
    /// socket; that counts as a change too, as some were missed.
    pub fn wait(&self) -> io::Result<()> {
        match self.0.recv_from_full() {
            Ok(_) => Ok(()),
            Err(error) if error.raw_os_error() == Some(ENOBUFS) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

/// `ENOBUFS` on Linux, which netlink reports when announcements were dropped.
const ENOBUFS: i32 = 105;

/// One reading of this machine's interfaces, for the questions that need several of them.
#[derive(Debug, Clone, Default)]
pub struct Machine {
    pub networks: Vec<Network>,
    pub links: Vec<Link>,
}

impl Machine {
    pub fn read() -> Self {
        let interfaces = up_interfaces();
        Self {
            networks: networks_of(&interfaces, &link_routes(), &DnsServers::read()),
            links: links_of(&interfaces),
        }
    }

    /// This machine's own addresses and hardware addresses, which the neighbour table leaves
    /// out.
    pub fn own_addresses(&self) -> Vec<(IpAddr, Option<Mac>)> {
        let ipv4 = self
            .networks
            .iter()
            .map(|network| (IpAddr::V4(network.address), network.mac));
        let ipv6 = self.links.iter().flat_map(|link| {
            link.ipv6
                .iter()
                .map(|(address, _)| (IpAddr::V6(*address), link.mac))
        });
        ipv4.chain(ipv6).collect()
    }

    /// Whether some of `targets` are on this machine's own networks, where devices answer
    /// directly rather than through a router. Loopback and link-local addresses always are.
    pub fn is_local(&self, targets: &Targets) -> bool {
        let always: [(IpAddr, u8); 4] = [
            (Ipv4Addr::LOCALHOST.into(), 8),
            (Ipv4Addr::new(169, 254, 0, 0).into(), 16),
            (Ipv6Addr::LOCALHOST.into(), 128),
            (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0).into(), 10),
        ];
        always
            .into_iter()
            .any(|(network, prefix)| targets.overlaps(network, prefix))
            || self
                .networks
                .iter()
                .any(|network| network.covered_by(targets))
            || self.links.iter().any(|link| link.covered_by(targets))
    }

    /// The default gateways, which are almost always routers.
    pub fn gateways(&self) -> Vec<IpAddr> {
        let ipv4 = self
            .networks
            .iter()
            .filter_map(|net| net.gateway)
            .map(IpAddr::V4);
        let ipv6 = self
            .links
            .iter()
            .filter_map(|link| link.gateway)
            .map(IpAddr::V6);
        let mut gateways: Vec<_> = ipv4.chain(ipv6).collect();
        gateways.dedup();
        gateways
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(address: &str, prefix: u8) -> Network {
        Network {
            interface: "eth0".to_owned(),
            address: address.parse().unwrap(),
            prefix,
            mac: None,
            gateway: None,
            dns: Vec::new(),
            wireless: false,
        }
    }

    #[test]
    fn targets_cover_the_subnet() {
        assert_eq!(
            network("192.168.1.42", 24).target().to_string(),
            "192.168.1.0/24"
        );
        assert_eq!(
            network("10.20.30.40", 8).target().to_string(),
            "10.20.0.0/16"
        );
    }

    #[test]
    fn listing_networks_does_not_fail() {
        for network in networks() {
            assert!(!network.address.is_loopback());
        }
        let machine = Machine::read();
        let _ = machine.gateways();
        let _ = machine.own_addresses();
        for link in links() {
            assert!(!link.ipv6.is_empty());
        }
    }

    fn route(interface: u32, network: &str, prefix: u8) -> LinkRoute {
        LinkRoute {
            interface,
            network: network.parse().unwrap(),
            prefix,
        }
    }

    #[test]
    fn an_address_with_a_subnet_keeps_it() {
        assert_eq!(
            subnet(
                3,
                "192.168.1.5".parse().unwrap(),
                24,
                &[route(3, "192.168.0.0", 16)]
            ),
            Some(24)
        );
    }

    #[test]
    fn a_lone_address_takes_the_subnet_routed_through_its_interface() {
        let routes = [
            route(2, "10.8.0.0", 24),
            route(3, "10.0.0.0", 8),
            route(3, "10.8.0.0", 24),
            route(3, "10.9.0.0", 24),
            route(3, "0.0.0.0", 1),
        ];
        let wg = |address: &str| subnet(3, address.parse().unwrap(), 32, &routes);
        assert_eq!(wg("10.8.0.2"), Some(24));
        assert_eq!(wg("10.7.0.2"), Some(8));
        assert_eq!(wg("100.64.0.2"), None);
        assert_eq!(subnet(4, "10.8.0.2".parse().unwrap(), 32, &routes), None);
    }

    fn route_message(scope: RouteScope, table: u32, prefix: u8) -> RouteMessage {
        let mut message = RouteMessage::default();
        message.header.address_family = AddressFamily::Inet;
        message.header.kind = RouteType::Unicast;
        message.header.scope = scope;
        message.header.destination_prefix_length = prefix;
        message.attributes = vec![
            RouteAttribute::Table(table),
            RouteAttribute::Destination(RouteAddress::Inet("10.8.0.0".parse().unwrap())),
            RouteAttribute::Oif(25),
        ];
        message
    }

    #[test]
    fn only_link_routes_of_the_main_table_count() {
        assert_eq!(
            link_route(&route_message(RouteScope::Link, 254, 24)),
            Some(route(25, "10.8.0.0", 24))
        );
        assert_eq!(
            link_route(&route_message(RouteScope::Universe, 254, 24)),
            None
        );
        assert_eq!(
            link_route(&route_message(RouteScope::Link, 51820, 24)),
            None
        );
        let mut default = route_message(RouteScope::Link, 254, 0);
        default
            .attributes
            .retain(|attribute| !matches!(attribute, RouteAttribute::Destination(_)));
        assert_eq!(link_route(&default), None);
    }

    #[test]
    fn the_routes_can_be_read() {
        let _ = link_routes();
    }

    #[test]
    fn networks_are_covered_by_scans_reaching_into_them() {
        let network = network("192.168.1.42", 24);
        let covers = |text| network.covered_by(&Targets::parse(text).unwrap());
        assert!(covers("192.168.1.0/24"));
        assert!(covers("192.168.1.7"));
        assert!(covers("192.168.0.0/16"));
        assert!(!covers("192.168.2.0/24"));
        assert!(!covers("10.0.0.0/8"));
        assert!(!covers("nas.lan"));
    }

    #[test]
    fn only_targets_beyond_every_network_are_remote() {
        let machine = Machine {
            networks: vec![network("192.168.1.42", 24)],
            links: vec![],
        };
        let local = |text| machine.is_local(&Targets::parse(text).unwrap());
        assert!(local("192.168.1.0/24"));
        assert!(local("192.168.1.9, 10.8.0.1"));
        assert!(local("127.0.0.1"));
        assert!(local("169.254.3.4"));
        assert!(local("fe80::1"));
        assert!(local("::1"));
        assert!(!local("192.168.2.0/24"));
        assert!(!local("10.8.0.0/24, 8.8.8.8"));
        assert!(!local("2001:db8::1"));
    }

    #[test]
    fn links_are_covered_by_scans_of_their_networks() {
        let link = Link {
            index: 2,
            mac: None,
            ipv4: vec![("192.168.1.42".parse().unwrap(), 24)],
            ipv6: vec![
                ("fe80::1".parse().unwrap(), 64),
                ("2001:db8:1::42".parse().unwrap(), 64),
            ],
            gateway: None,
        };
        let covers = |text| link.covered_by(&Targets::parse(text).unwrap());
        assert!(covers("192.168.1.0/24"));
        assert!(covers("192.168.1.10-20"));
        assert!(covers("2001:db8:1::5"));
        assert!(!covers("192.168.2.0/24"));
        assert!(!covers("fe80::5"));
        assert!(!covers("nas.lan"));
        assert!(link.has("2001:db8:1::1".parse().unwrap()));
        assert!(link.has("2001:db8:1::ffff".parse().unwrap()));
        assert!(!link.has("2001:db8:2::1".parse().unwrap()));
        crate::scope::remember("fe80::77".parse().unwrap(), 2);
        assert!(link.has("fe80::77".parse().unwrap()));
        assert!(!link.has("fe80::78".parse().unwrap()));
    }
}
