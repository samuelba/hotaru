//! What to scan: the "feeder". One line of text names addresses, ranges, subnets and host names,
//! separated by commas, spaces or new lines. IPv4 and IPv6 mix freely.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// More hosts than this ask for a confirmation before a scan.
pub const LARGE: u64 = 65_536;
/// Ranges wider than a /8 are refused outright.
pub const LIMIT: u64 = 1 << 24;
/// The widest IPv6 subnet that stays under [`LIMIT`].
const WIDEST_IPV6: u8 = 104;

/// One piece of a target list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Target {
    /// A subnet such as `192.168.1.0/24` or `2001:db8::/120`.
    Cidr { network: IpAddr, prefix: u8 },
    /// An inclusive range such as `10.0.0.1-10.0.0.50`, `10.0.0.1-50` or
    /// `2001:db8::1-2001:db8::ff`.
    Range { start: IpAddr, end: IpAddr },
    /// A link-local address on a named interface, such as `fe80::1%eth0`.
    Scoped { address: Ipv6Addr, zone: String },
    /// A name to resolve before the scan.
    Host(String),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TargetError {
    #[error("enter an address, a range or a subnet, like 192.168.1.0/24")]
    Empty,
    #[error("“{0}” is not an address, a range or a subnet")]
    Invalid(String),
    #[error("“{0}” has a prefix longer than the address")]
    Prefix(String),
    #[error("“{0}” ends before it starts")]
    Backwards(String),
    #[error("“{0}” mixes IPv4 and IPv6")]
    Mixed(String),
    #[error(
        "“{0}”: an IPv6 network is too large to scan address by address. Scan your local \
         network instead; Hotaru finds its IPv6 devices automatically"
    )]
    Ipv6TooWide(String),
    #[error("{0} hosts are too many: scan a /8 or less at a time")]
    TooMany(u64),
}

/// The bits of an address, IPv4 ones in the low 32.
fn bits(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(address) => u128::from(address.to_bits()),
        IpAddr::V6(address) => address.to_bits(),
    }
}

/// How many bits addresses of this family have.
fn width(address: IpAddr) -> u32 {
    if address.is_ipv4() { 32 } else { 128 }
}

/// The address with `bits`, in the family of `like`.
fn from_bits(bits: u128, like: IpAddr) -> IpAddr {
    match like {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::from_bits(u32::try_from(bits).unwrap_or(u32::MAX))),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::from_bits(bits)),
    }
}

/// The host part of a `prefix` in a family `width` bits wide.
fn host_mask(prefix: u8, width: u32) -> u128 {
    let host_bits = width.saturating_sub(u32::from(prefix));
    1u128
        .checked_shl(host_bits)
        .map_or(u128::MAX, |size| size - 1)
}

fn network_of(address: IpAddr, prefix: u8) -> u128 {
    bits(address) & !host_mask(prefix, width(address))
}

/// Whether `address` is in the subnet of `network` that is `prefix` bits long.
pub fn in_subnet(address: IpAddr, network: IpAddr, prefix: u8) -> bool {
    address.is_ipv4() == network.is_ipv4()
        && network_of(address, prefix) == network_of(network, prefix)
}

#[allow(clippy::len_without_is_empty)]
impl Target {
    /// How many addresses this names; a host name counts as one.
    pub fn len(&self) -> u64 {
        self.bounds().map_or(1, |(first, last)| {
            u64::try_from(last.wrapping_sub(first).saturating_add(1)).unwrap_or(u64::MAX)
        })
    }

    /// The first address this names, which also tells its family; none for a host name.
    fn address(&self) -> Option<IpAddr> {
        match self {
            Target::Cidr {
                network: address, ..
            }
            | Target::Range { start: address, .. } => Some(*address),
            Target::Scoped { address, .. } => Some(IpAddr::V6(*address)),
            Target::Host(_) => None,
        }
    }

    /// The first and last address, as bits.
    fn bounds(&self) -> Option<(u128, u128)> {
        match self {
            Target::Cidr { network, prefix } => {
                let first = bits(*network);
                let last = first | host_mask(*prefix, width(*network));
                // IPv4 subnets with room for them skip their network and broadcast addresses.
                if network.is_ipv4() && last - first > 1 {
                    Some((first + 1, last - 1))
                } else {
                    Some((first, last))
                }
            }
            Target::Range { start, end } => Some((bits(*start), bits(*end))),
            Target::Scoped { address, .. } => Some((address.to_bits(), address.to_bits())),
            Target::Host(_) => None,
        }
    }

    /// The addresses, in order. Host names are left out: they are resolved separately.
    pub fn addresses(&self) -> impl Iterator<Item = IpAddr> + use<> {
        self.bounds()
            .zip(self.address())
            .into_iter()
            .flat_map(|((first, last), like)| (first..=last).map(move |bits| from_bits(bits, like)))
    }

    fn contains(&self, address: IpAddr) -> bool {
        match self {
            Target::Cidr { network, prefix } => in_subnet(address, *network, *prefix),
            Target::Range { start, end } => (*start..=*end).contains(&address),
            Target::Scoped { address: own, .. } => address == IpAddr::V6(*own),
            Target::Host(_) => false,
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::Cidr { network, prefix } => write!(f, "{network}/{prefix}"),
            Target::Range { start, end } if start == end => write!(f, "{start}"),
            Target::Range { start, end } => write!(f, "{start}-{end}"),
            Target::Scoped { address, zone } => write!(f, "{address}%{zone}"),
            Target::Host(name) => f.write_str(name),
        }
    }
}

impl FromStr for Target {
    type Err = TargetError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = || TargetError::Invalid(text.to_owned());
        if let Some((address, prefix)) = text.split_once('/') {
            let address: IpAddr = address.parse().map_err(|_| invalid())?;
            let prefix: u8 = prefix.parse().map_err(|_| invalid())?;
            if u32::from(prefix) > width(address) {
                return Err(TargetError::Prefix(text.to_owned()));
            }
            if address.is_ipv6() && prefix < WIDEST_IPV6 {
                return Err(TargetError::Ipv6TooWide(text.to_owned()));
            }
            return Ok(Target::Cidr {
                network: from_bits(network_of(address, prefix), address),
                prefix,
            });
        }
        if let Ok(address) = text.parse::<IpAddr>() {
            return Ok(Target::Range {
                start: address,
                end: address,
            });
        }
        if let Some((address, zone)) = text.split_once('%') {
            return match address.parse::<Ipv6Addr>() {
                Ok(address) if address.is_unicast_link_local() && !zone.is_empty() => {
                    Ok(Target::Scoped {
                        address,
                        zone: zone.to_owned(),
                    })
                }
                _ => Err(invalid()),
            };
        }
        if let Some((start, end)) = text.split_once('-')
            && let Ok(start) = start.parse::<IpAddr>()
        {
            let end = match (end.parse::<IpAddr>().ok(), start) {
                (Some(end), _) if end.is_ipv4() != start.is_ipv4() => {
                    return Err(TargetError::Mixed(text.to_owned()));
                }
                (Some(end), _) => end,
                // `10.0.0.1-50` keeps the first three octets.
                (None, IpAddr::V4(start)) => {
                    let last: u8 = end.parse().map_err(|_| invalid())?;
                    let [a, b, c, _] = start.octets();
                    IpAddr::V4(Ipv4Addr::new(a, b, c, last))
                }
                (None, IpAddr::V6(_)) => return Err(invalid()),
            };
            if end < start {
                return Err(TargetError::Backwards(text.to_owned()));
            }
            return Ok(Target::Range { start, end });
        }
        if is_host_name(text) {
            Ok(Target::Host(text.to_ascii_lowercase()))
        } else {
            Err(invalid())
        }
    }
}

/// A DNS name: labels of letters, digits and hyphens, not all digits.
fn is_host_name(text: &str) -> bool {
    let text = text.strip_suffix('.').unwrap_or(text);
    !text.is_empty()
        && text.len() <= 253
        && !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
        && text.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        })
}

/// A parsed target list.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Targets(pub Vec<Target>);

impl Targets {
    /// Parses a list separated by commas, semicolons, white space or new lines. Text after `#`
    /// is a comment, so a hosts-style file can be pasted or imported as it is.
    pub fn parse(text: &str) -> Result<Self, TargetError> {
        let targets = text
            .lines()
            .map(|line| line.split('#').next().unwrap_or_default())
            .flat_map(|line| line.split([',', ';', ' ', '\t']))
            .map(str::trim)
            .filter(|piece| !piece.is_empty())
            .map(str::parse)
            .collect::<Result<Vec<Target>, _>>()?;
        if targets.is_empty() {
            return Err(TargetError::Empty);
        }
        let targets = Targets(targets);
        let count = targets.len();
        if count > LIMIT {
            return Err(TargetError::TooMany(count));
        }
        Ok(targets)
    }

    /// How many hosts the list names, counting overlaps twice.
    pub fn len(&self) -> u64 {
        self.0.iter().map(Target::len).fold(0, u64::saturating_add)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether a scan of this list deserves a second thought.
    pub fn is_large(&self) -> bool {
        self.len() > LARGE
    }

    /// The host names to resolve.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.iter().filter_map(|target| match target {
            Target::Host(name) => Some(name.as_str()),
            _ => None,
        })
    }

    /// Every address, once, in the order given.
    pub fn addresses(&self) -> Vec<IpAddr> {
        let mut seen = std::collections::HashSet::new();
        self.0
            .iter()
            .flat_map(Target::addresses)
            .filter(|address| seen.insert(*address))
            .collect()
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        self.0.iter().any(|target| target.contains(address))
    }

    /// The link-local addresses given with their interface, such as `fe80::1%eth0`.
    pub fn zones(&self) -> impl Iterator<Item = (Ipv6Addr, &str)> {
        self.0.iter().filter_map(|target| match target {
            Target::Scoped { address, zone } => Some((*address, zone.as_str())),
            _ => None,
        })
    }

    /// Whether any address of the subnet `network/prefix` is in the list.
    pub fn overlaps(&self, network: IpAddr, prefix: u8) -> bool {
        let first = network_of(network, prefix);
        let last = first | host_mask(prefix, width(network));
        self.0.iter().any(|target| {
            target
                .address()
                .is_some_and(|address| address.is_ipv4() == network.is_ipv4())
                && target
                    .bounds()
                    .is_some_and(|(start, end)| start <= last && first <= end)
        })
    }
}

impl fmt::Display for Targets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, target) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{target}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn subnets_skip_their_network_and_broadcast_addresses() {
        let targets = Targets::parse("192.168.1.77/24").unwrap();
        assert_eq!(targets.to_string(), "192.168.1.0/24");
        let addresses = targets.addresses();
        assert_eq!(addresses.len(), 254);
        assert_eq!(targets.len(), 254);
        assert_eq!(addresses[0], ip("192.168.1.1"));
        assert_eq!(addresses[253], ip("192.168.1.254"));
    }

    #[test]
    fn tiny_subnets_keep_every_address() {
        assert_eq!(Targets::parse("10.0.0.0/31").unwrap().addresses().len(), 2);
        assert_eq!(
            Targets::parse("10.0.0.9/32").unwrap().addresses(),
            vec![ip("10.0.0.9")]
        );
    }

    #[test]
    fn ranges_take_full_or_short_ends() {
        let full = Targets::parse("10.0.0.1-10.0.0.5").unwrap();
        let short = Targets::parse("10.0.0.1-5").unwrap();
        assert_eq!(full, short);
        assert_eq!(full.len(), 5);
        assert_eq!(full.to_string(), "10.0.0.1-10.0.0.5");
        assert_eq!(
            Targets::parse("10.0.0.255-10.0.1.1")
                .unwrap()
                .addresses()
                .len(),
            3
        );
        assert_eq!(Targets::parse("10.0.0.7").unwrap().to_string(), "10.0.0.7");
    }

    #[test]
    fn lists_mix_pieces_and_drop_duplicates() {
        let targets =
            Targets::parse("10.0.0.1, 10.0.0.1-2\n# a comment\nrouter.lan; nas.local # nas")
                .unwrap();
        assert_eq!(targets.0.len(), 4);
        assert_eq!(targets.addresses(), vec![ip("10.0.0.1"), ip("10.0.0.2")]);
        assert_eq!(
            targets.names().collect::<Vec<_>>(),
            ["router.lan", "nas.local"]
        );
    }

    #[test]
    fn mistakes_are_explained() {
        assert_eq!(Targets::parse("  "), Err(TargetError::Empty));
        assert_eq!(
            Targets::parse("10.0.0.0/33"),
            Err(TargetError::Prefix("10.0.0.0/33".to_owned()))
        );
        assert_eq!(
            Targets::parse("2001:db8::/129"),
            Err(TargetError::Prefix("2001:db8::/129".to_owned()))
        );
        assert_eq!(
            Targets::parse("10.0.0.9-3"),
            Err(TargetError::Backwards("10.0.0.9-3".to_owned()))
        );
        assert_eq!(
            Targets::parse("10.0.0.300"),
            Err(TargetError::Invalid("10.0.0.300".to_owned()))
        );
        assert_eq!(
            Targets::parse("not!a host"),
            Err(TargetError::Invalid("not!a".to_owned()))
        );
        assert!(matches!(
            Targets::parse("0.0.0.0/4"),
            Err(TargetError::TooMany(_))
        ));
        assert!(Targets::parse("10.0.0.0/8").unwrap().is_large());
    }

    #[test]
    fn membership_follows_the_pieces() {
        let targets = Targets::parse("192.168.1.0/24, 10.0.0.5-9").unwrap();
        assert!(targets.contains(ip("192.168.1.200")));
        assert!(targets.contains(ip("10.0.0.9")));
        assert!(!targets.contains(ip("10.0.0.10")));
        assert!(!targets.contains(ip("192.168.2.1")));
    }

    #[test]
    fn ipv6_addresses_ranges_and_small_subnets_are_scanned() {
        let targets = Targets::parse("2001:db8::1, 2001:db8::10-2001:db8::12").unwrap();
        assert_eq!(
            targets.addresses(),
            vec![
                ip("2001:db8::1"),
                ip("2001:db8::10"),
                ip("2001:db8::11"),
                ip("2001:db8::12")
            ]
        );
        let subnet = Targets::parse("2001:db8::77/120").unwrap();
        assert_eq!(subnet.to_string(), "2001:db8::/120");
        // IPv6 has no broadcast address to skip.
        assert_eq!(subnet.len(), 256);
        assert_eq!(subnet.addresses()[0], ip("2001:db8::"));
        assert!(subnet.contains(ip("2001:db8::ff")));
        assert!(!subnet.contains(ip("2001:db8::100")));
        assert!(!subnet.contains(ip("0.0.0.255")));
    }

    #[test]
    fn ipv4_and_ipv6_mix_in_one_list() {
        let targets = Targets::parse("10.0.0.1, ::1").unwrap();
        assert_eq!(targets.addresses(), vec![ip("10.0.0.1"), ip("::1")]);
        assert!(targets.contains(ip("::1")));
        assert!(!targets.contains(ip("::2")));
    }

    #[test]
    fn ipv6_mistakes_are_explained() {
        assert_eq!(
            Targets::parse("2001:db8::/64"),
            Err(TargetError::Ipv6TooWide("2001:db8::/64".to_owned()))
        );
        assert!(
            TargetError::Ipv6TooWide(String::new())
                .to_string()
                .contains("finds its IPv6 devices automatically")
        );
        assert!(Targets::parse("2001:db8::/104").unwrap().is_large());
        assert_eq!(
            Targets::parse("10.0.0.1-2001:db8::1"),
            Err(TargetError::Mixed("10.0.0.1-2001:db8::1".to_owned()))
        );
        assert_eq!(
            Targets::parse("2001:db8::1-ff"),
            Err(TargetError::Invalid("2001:db8::1-ff".to_owned()))
        );
        assert_eq!(
            Targets::parse("2001:db8::9-2001:db8::1"),
            Err(TargetError::Backwards("2001:db8::9-2001:db8::1".to_owned()))
        );
        assert_eq!(
            Targets::parse("2001:db8::1%eth0"),
            Err(TargetError::Invalid("2001:db8::1%eth0".to_owned()))
        );
    }

    #[test]
    fn huge_ranges_cannot_add_up_to_a_small_count() {
        let text = "::-::ffff:ffff:ffff:ffff 2001:db8::1-2001:db8::2";
        assert_eq!(Targets::parse(text), Err(TargetError::TooMany(u64::MAX)));
    }

    #[test]
    fn link_local_addresses_may_name_their_interface() {
        let targets = Targets::parse("fe80::1%lo").unwrap();
        assert_eq!(targets.addresses(), vec![ip("fe80::1")]);
        assert_eq!(targets.to_string(), "fe80::1%lo");
        assert!(targets.contains(ip("fe80::1")));
        let zones: Vec<_> = targets.zones().collect();
        assert_eq!(zones, [("fe80::1".parse().unwrap(), "lo")]);
    }

    #[test]
    fn subnets_contain_addresses_of_their_family() {
        assert!(in_subnet(ip("2001:db8::9"), ip("2001:db8::42"), 64));
        assert!(!in_subnet(ip("2001:db9::9"), ip("2001:db8::42"), 64));
        assert!(!in_subnet(ip("10.0.0.1"), ip("::"), 0));
    }

    proptest! {
        #[test]
        fn counted_and_listed_hosts_agree(bits: u32, prefix in 16u8..=32) {
            let network = IpAddr::V4(Ipv4Addr::from_bits(bits));
            let target = Target::Cidr { network: from_bits(network_of(network, prefix), network), prefix };
            prop_assert_eq!(target.addresses().count() as u64, target.len());
        }

        #[test]
        fn counted_and_listed_ipv6_hosts_agree(bits: u128, prefix in 112u8..=128) {
            let network = IpAddr::V6(Ipv6Addr::from_bits(bits));
            let target = Target::Cidr { network: from_bits(network_of(network, prefix), network), prefix };
            prop_assert_eq!(target.addresses().count() as u64, target.len());
        }

        #[test]
        fn ranges_round_trip_through_text(a: u32, span in 0u32..1000) {
            let start = Ipv4Addr::from_bits(a.min(u32::MAX - span));
            let end = Ipv4Addr::from_bits(start.to_bits() + span);
            let target = Target::Range { start: start.into(), end: end.into() };
            prop_assert_eq!(target.to_string().parse::<Target>().unwrap(), target);
        }

        #[test]
        fn ipv6_ranges_round_trip_through_text(a: u128, span in 0u128..1000) {
            let start = Ipv6Addr::from_bits(a.min(u128::MAX - span));
            let end = Ipv6Addr::from_bits(start.to_bits() + span);
            let target = Target::Range { start: start.into(), end: end.into() };
            prop_assert_eq!(target.to_string().parse::<Target>().unwrap(), target);
        }
    }
}
