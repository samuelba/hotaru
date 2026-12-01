//! The networks this machine sits on, to offer them as scan targets.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::host::Mac;
use crate::targets::{Target, Targets};

/// One IPv4 network of one interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Network {
    pub interface: String,
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub mac: Option<Mac>,
    pub gateway: Option<Ipv4Addr>,
    pub wireless: bool,
}

impl Network {
    /// The whole subnet, capped at a /16 so a huge corporate network stays scannable.
    pub fn target(&self) -> Target {
        let prefix = self.prefix.max(16);
        let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
        Target::Cidr {
            network: Ipv4Addr::from_bits(self.address.to_bits() & mask),
            prefix,
        }
    }

    pub fn targets(&self) -> Targets {
        Targets(vec![self.target()])
    }
}

/// The machine's IPv4 networks that are up, leaving out loopback and point-to-point links.
/// The one with the default route comes first.
pub fn networks() -> Vec<Network> {
    let default = netdev::get_default_interface()
        .ok()
        .map(|interface| interface.index);
    let mut networks: Vec<(bool, Network)> = netdev::get_interfaces()
        .into_iter()
        .filter(|interface| interface.is_up() && !interface.is_loopback())
        .flat_map(|interface| {
            let gateway = interface
                .gateway
                .as_ref()
                .and_then(|gateway| gateway.ipv4.first().copied());
            let mac = interface
                .mac_addr
                .map(|mac| Mac(mac.octets()))
                .filter(|mac| !mac.is_zero());
            let wireless = interface.if_type == netdev::prelude::InterfaceType::Wireless80211
                || interface.name.starts_with("wl");
            let is_default = Some(interface.index) == default;
            interface
                .ipv4
                .iter()
                .filter(|net| net.prefix_len() < 31 && !net.addr().is_link_local())
                .map(|net| {
                    (
                        is_default,
                        Network {
                            interface: interface.name.clone(),
                            address: net.addr(),
                            prefix: net.prefix_len(),
                            mac,
                            gateway,
                            wireless,
                        },
                    )
                })
                .collect::<Vec<_>>()
        })
        .collect();
    networks.sort_by_key(|(is_default, network)| (!is_default, network.interface.clone()));
    networks.into_iter().map(|(_, network)| network).collect()
}

/// This machine's own addresses and hardware addresses, which the neighbour table leaves out.
pub fn own_addresses() -> Vec<(Ipv4Addr, Option<Mac>)> {
    networks()
        .into_iter()
        .map(|network| (network.address, network.mac))
        .collect()
}

/// The default gateways, which are almost always routers.
pub fn gateways() -> Vec<Ipv4Addr> {
    let mut gateways: Vec<_> = networks()
        .into_iter()
        .filter_map(|net| net.gateway)
        .collect();
    gateways.dedup();
    gateways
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
        let _ = gateways();
        let _ = own_addresses();
    }
}
