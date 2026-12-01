//! What to scan: the "feeder". One line of text names addresses, ranges, subnets and host names,
//! separated by commas, spaces or new lines.

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// More hosts than this ask for a confirmation before a scan.
pub const LARGE: u64 = 65_536;
/// Ranges wider than a /8 are refused outright.
pub const LIMIT: u64 = 1 << 24;

/// One piece of a target list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Target {
    /// A subnet such as `192.168.1.0/24`.
    Cidr { network: Ipv4Addr, prefix: u8 },
    /// An inclusive range such as `10.0.0.1-10.0.0.50` or `10.0.0.1-50`.
    Range { start: Ipv4Addr, end: Ipv4Addr },
    /// A name to resolve before the scan.
    Host(String),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TargetError {
    #[error("enter an address, a range or a subnet, like 192.168.1.0/24")]
    Empty,
    #[error("“{0}” is not an address, a range or a subnet")]
    Invalid(String),
    #[error("“{0}” has a prefix longer than /32")]
    Prefix(String),
    #[error("“{0}” ends before it starts")]
    Backwards(String),
    #[error("{0} hosts are too many: scan a /8 or less at a time")]
    TooMany(u64),
}

#[allow(clippy::len_without_is_empty)]
impl Target {
    /// How many addresses this names; a host name counts as one.
    pub fn len(&self) -> u64 {
        match self {
            Target::Cidr { prefix, .. } => {
                let all = 1u64 << (32 - u32::from(*prefix));
                // The network and broadcast addresses are skipped on subnets with room for them.
                if all > 2 { all - 2 } else { all }
            }
            Target::Range { start, end } => u64::from(end.to_bits() - start.to_bits()) + 1,
            Target::Host(_) => 1,
        }
    }

    /// The addresses, in order. Host names are left out: they are resolved separately.
    pub fn addresses(&self) -> impl Iterator<Item = Ipv4Addr> + use<> {
        let (first, last) = match self {
            Target::Cidr { network, prefix } => {
                let bits = network.to_bits();
                let size = 1u64 << (32 - u32::from(*prefix));
                let last = u32::try_from(u64::from(bits) + size - 1).unwrap_or(u32::MAX);
                if size > 2 {
                    (Some(bits + 1), last - 1)
                } else {
                    (Some(bits), last)
                }
            }
            Target::Range { start, end } => (Some(start.to_bits()), end.to_bits()),
            Target::Host(_) => (None, 0),
        };
        first
            .into_iter()
            .flat_map(move |first| first..=last)
            .map(Ipv4Addr::from_bits)
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::Cidr { network, prefix } => write!(f, "{network}/{prefix}"),
            Target::Range { start, end } if start == end => write!(f, "{start}"),
            Target::Range { start, end } => write!(f, "{start}-{end}"),
            Target::Host(name) => f.write_str(name),
        }
    }
}

impl FromStr for Target {
    type Err = TargetError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = || TargetError::Invalid(text.to_owned());
        if let Some((address, prefix)) = text.split_once('/') {
            let address: Ipv4Addr = address.parse().map_err(|_| invalid())?;
            let prefix: u8 = prefix.parse().map_err(|_| invalid())?;
            if prefix > 32 {
                return Err(TargetError::Prefix(text.to_owned()));
            }
            return Ok(Target::Cidr {
                network: Ipv4Addr::from_bits(address.to_bits() & mask(prefix)),
                prefix,
            });
        }
        if let Some((start, end)) = text.split_once('-')
            && let Ok(start) = start.parse::<Ipv4Addr>()
        {
            let end = if let Ok(end) = end.parse::<Ipv4Addr>() {
                end
            } else {
                // `10.0.0.1-50` keeps the first three octets.
                let last: u8 = end.parse().map_err(|_| invalid())?;
                let [a, b, c, _] = start.octets();
                Ipv4Addr::new(a, b, c, last)
            };
            if end < start {
                return Err(TargetError::Backwards(text.to_owned()));
            }
            return Ok(Target::Range { start, end });
        }
        if let Ok(address) = text.parse::<Ipv4Addr>() {
            return Ok(Target::Range {
                start: address,
                end: address,
            });
        }
        if is_host_name(text) {
            Ok(Target::Host(text.to_ascii_lowercase()))
        } else {
            Err(invalid())
        }
    }
}

fn mask(prefix: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)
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
        self.0.iter().map(Target::len).sum()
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
    pub fn addresses(&self) -> Vec<Ipv4Addr> {
        let mut seen = std::collections::HashSet::new();
        self.0
            .iter()
            .flat_map(Target::addresses)
            .filter(|address| seen.insert(*address))
            .collect()
    }

    pub fn contains(&self, address: Ipv4Addr) -> bool {
        self.0.iter().any(|target| match target {
            Target::Cidr { network, prefix } => {
                address.to_bits() & mask(*prefix) == network.to_bits()
            }
            Target::Range { start, end } => (*start..=*end).contains(&address),
            Target::Host(_) => false,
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

    fn ip(text: &str) -> Ipv4Addr {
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

    proptest! {
        #[test]
        fn counted_and_listed_hosts_agree(bits: u32, prefix in 16u8..=32) {
            let target = Target::Cidr { network: Ipv4Addr::from_bits(bits & mask(prefix)), prefix };
            prop_assert_eq!(target.addresses().count() as u64, target.len());
        }

        #[test]
        fn ranges_round_trip_through_text(a: u32, span in 0u32..1000) {
            let start = Ipv4Addr::from_bits(a.min(u32::MAX - span));
            let end = Ipv4Addr::from_bits(start.to_bits() + span);
            let target = Target::Range { start, end };
            prop_assert_eq!(target.to_string().parse::<Target>().unwrap(), target);
        }
    }
}
