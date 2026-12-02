//! Link-local IPv6 addresses (`fe80::/10`) only mean something on one interface. Hotaru
//! remembers which interface it met each one on, so connections to them find their way, and
//! writes addresses the way URLs, `ip:port` lines and programs expect them.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::{LazyLock, Mutex};

/// Where addresses were met, as the neighbour table, mDNS and echo replies tell it.
static SCOPES: LazyLock<Mutex<HashMap<Ipv6Addr, u32>>> = LazyLock::new(Mutex::default);
/// Interfaces the user gave, as in `fe80::1%eth0`; these win over what was met.
static GIVEN: LazyLock<Mutex<HashMap<Ipv6Addr, u32>>> = LazyLock::new(Mutex::default);
static DEFAULT: LazyLock<u32> =
    LazyLock::new(|| netdev::get_default_interface().map_or(0, |interface| interface.index));

/// Notes that `address` was met on the interface with index `interface`.
pub fn remember(address: Ipv6Addr, interface: u32) {
    remember_all([(address, interface)]);
}

/// Notes where each address was met, taking the lock once.
pub fn remember_all(met: impl IntoIterator<Item = (Ipv6Addr, u32)>) {
    let Ok(mut scopes) = SCOPES.lock() else {
        return;
    };
    for (address, interface) in met {
        if interface != 0 && address.is_unicast_link_local() {
            scopes.insert(address, interface);
        }
    }
}

/// Notes the zone of `fe80::1%eth0`: an interface name or index.
pub fn remember_zone(address: Ipv6Addr, zone: &str) {
    let index = zone.parse().ok().or_else(|| {
        netdev::get_interfaces()
            .into_iter()
            .find(|interface| interface.name == zone)
            .map(|interface| interface.index)
    });
    if let Some(index) = index.filter(|index| *index != 0)
        && address.is_unicast_link_local()
        && let Ok(mut given) = GIVEN.lock()
    {
        given.insert(address, index);
    }
}

/// The interface a link-local `address` was given with or met on, if any.
pub fn known(address: Ipv6Addr) -> Option<u32> {
    let lookup = |map: &Mutex<HashMap<Ipv6Addr, u32>>| {
        map.lock().ok().and_then(|map| map.get(&address).copied())
    };
    lookup(&GIVEN).or_else(|| lookup(&SCOPES))
}

/// The interface `address` is reached on: as given or met, else the default one. Zero for
/// addresses that need none.
pub fn of(address: Ipv6Addr) -> u32 {
    if !address.is_unicast_link_local() {
        return 0;
    }
    known(address).unwrap_or(*DEFAULT)
}

/// `ip` as programs like `ssh` and `ping` take it: link-local ones with their interface, such as
/// `fe80::1%2`.
pub fn zoned(ip: IpAddr) -> String {
    match ip {
        IpAddr::V6(address) => match of(address) {
            0 => address.to_string(),
            scope => format!("{address}%{scope}"),
        },
        IpAddr::V4(_) => ip.to_string(),
    }
}

/// `ip` as the host part of a URL or an HTTP `Host` header, with IPv6 in brackets.
pub fn url_host(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    }
}

/// Where to connect to reach `port` on `ip`. Written out, it is an `ip:port` line.
pub fn socket(ip: IpAddr, port: u16) -> SocketAddr {
    match ip {
        IpAddr::V6(address) => SocketAddrV6::new(address, port, 0, of(address)).into(),
        IpAddr::V4(_) => SocketAddr::new(ip, port),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn link_local_addresses_carry_their_interface() {
        let address: Ipv6Addr = "fe80::1234".parse().unwrap();
        remember(address, 7);
        assert_eq!(
            socket(IpAddr::V6(address), 22),
            SocketAddr::V6(SocketAddrV6::new(address, 22, 0, 7))
        );
        remember_zone(address, "9");
        assert_eq!(of(address), 9);
        assert_eq!(zoned(IpAddr::V6(address)), "fe80::1234%9");
    }

    #[test]
    fn a_given_interface_wins_over_where_the_address_was_met() {
        let address: Ipv6Addr = "fe80::5678".parse().unwrap();
        assert_eq!(known(address), None);
        remember_zone(address, "4");
        remember(address, 8);
        assert_eq!(known(address), Some(4));
    }

    #[test]
    fn other_addresses_need_no_interface() {
        let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
        remember(global, 7);
        assert_eq!(of(global), 0);
        assert_eq!(zoned(IpAddr::V6(global)), "2001:db8::1");
        assert_eq!(url_host(IpAddr::V6(global)), "[2001:db8::1]");
        assert_eq!(
            socket(IpAddr::V6(global), 22).to_string(),
            "[2001:db8::1]:22"
        );
        assert_eq!(
            socket(IpAddr::V4(Ipv4Addr::LOCALHOST), 80),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 80))
        );
    }
}
