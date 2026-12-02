//! Remembering scans and telling what changed since the last one: devices that are new, gone,
//! moved to another address, or opened and closed ports.

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::host::{Host, Mac, Ping};

/// A host as a past scan saw it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Seen {
    pub ip: IpAddr,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv6: Vec<Ipv6Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<Mac>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ping: Option<Ping>,
}

impl Seen {
    /// Whether `ip` is one of the host's addresses.
    fn has(&self, ip: IpAddr) -> bool {
        self.ip == ip || matches!(ip, IpAddr::V6(address) if self.ipv6.contains(&address))
    }
}

/// The hosts one scan found up.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    /// The target list as typed, which ties scans of the same network together.
    pub targets: String,
    /// The port list, so port changes are only told between scans that tried the same ports.
    pub ports: String,
    /// Seconds since the Unix epoch.
    pub taken: i64,
    pub hosts: Vec<Seen>,
}

impl Snapshot {
    pub fn of<'a>(
        targets: String,
        ports: String,
        taken: i64,
        hosts: impl IntoIterator<Item = &'a Host>,
    ) -> Self {
        let hosts = hosts
            .into_iter()
            .filter(|host| host.alive)
            .map(|host| Seen {
                ip: host.ip,
                ipv6: host.ipv6.clone(),
                mac: host.mac,
                name: host.name().map(str::to_owned),
                ports: host.open_ports().collect(),
                ping: host.ping,
            })
            .collect();
        Self {
            targets,
            ports,
            taken,
            hosts,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Change {
    New,
    Gone,
    /// The same device, now at another address.
    Moved {
        from: IpAddr,
    },
    Ports {
        opened: Vec<u16>,
        closed: Vec<u16>,
    },
}

/// What changed from `before` to `after`, by the address each host has now (or had, when gone).
/// Hosts are matched by hardware address where both scans know it, else by IP address. A device
/// moved only when its old address is none of its addresses now, and not merely a new IPv6
/// address: IPv6 privacy addresses change by themselves.
pub fn diff(before: &Snapshot, after: &Snapshot) -> BTreeMap<IpAddr, Change> {
    let compare_ports = before.ports == after.ports;
    let mut matched = HashSet::new();
    let mut changes = BTreeMap::new();
    for host in &after.hosts {
        let previous = before
            .hosts
            .iter()
            .enumerate()
            .find(|(_, old)| match (old.mac, host.mac) {
                (Some(old), Some(new)) => old == new,
                _ => old.ip == host.ip,
            });
        let Some((index, old)) = previous else {
            changes.insert(host.ip, Change::New);
            continue;
        };
        matched.insert(index);
        let moved = !host.has(old.ip) && (old.ip.is_ipv4() || host.ip.is_ipv4());
        if moved {
            changes.insert(host.ip, Change::Moved { from: old.ip });
            continue;
        }
        if compare_ports {
            let opened: Vec<u16> = host
                .ports
                .iter()
                .filter(|port| !old.ports.contains(port))
                .copied()
                .collect();
            let closed: Vec<u16> = old
                .ports
                .iter()
                .filter(|port| !host.ports.contains(port))
                .copied()
                .collect();
            if !opened.is_empty() || !closed.is_empty() {
                changes.insert(host.ip, Change::Ports { opened, closed });
            }
        }
    }
    let now: HashSet<_> = after.hosts.iter().map(|host| host.ip).collect();
    for (index, old) in before.hosts.iter().enumerate() {
        if !matched.contains(&index) && !now.contains(&old.ip) {
            changes.insert(old.ip, Change::Gone);
        }
    }
    changes
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn seen(last: u8, mac: Option<u8>, ports: &[u16]) -> Seen {
        Seen {
            ip: Ipv4Addr::new(10, 0, 0, last).into(),
            ipv6: Vec::new(),
            mac: mac.map(|byte| Mac([0, 0, 0, 0, 0, byte])),
            name: None,
            ports: ports.to_vec(),
            ping: None,
        }
    }

    fn snapshot(hosts: Vec<Seen>) -> Snapshot {
        Snapshot {
            targets: "10.0.0.0/24".to_owned(),
            ports: "common".to_owned(),
            taken: 0,
            hosts,
        }
    }

    #[test]
    fn nothing_changed_means_no_changes() {
        let hosts = vec![seen(1, Some(1), &[80]), seen(2, None, &[])];
        assert!(diff(&snapshot(hosts.clone()), &snapshot(hosts)).is_empty());
    }

    #[test]
    fn arrivals_departures_and_moves_are_told() {
        let before = snapshot(vec![
            seen(1, Some(1), &[]),
            seen(2, Some(2), &[]),
            seen(3, None, &[]),
        ]);
        let after = snapshot(vec![
            seen(1, Some(1), &[]),
            seen(9, Some(2), &[]),
            seen(4, None, &[]),
        ]);
        let changes = diff(&before, &after);
        let ip = |last| IpAddr::V4(Ipv4Addr::new(10, 0, 0, last));
        assert_eq!(changes[&ip(9)], Change::Moved { from: ip(2) });
        assert_eq!(changes[&ip(4)], Change::New);
        assert_eq!(changes[&ip(3)], Change::Gone);
        assert!(!changes.contains_key(&ip(2)));
        assert_eq!(changes.len(), 3);
    }

    #[test]
    fn a_new_ipv6_privacy_address_is_no_move() {
        let at = |ip: &str| Seen {
            ip: ip.parse().unwrap(),
            ..seen(0, Some(1), &[])
        };
        let before = snapshot(vec![at("2001:db8::aaaa")]);
        let after = snapshot(vec![at("2001:db8::bbbb")]);
        assert!(diff(&before, &after).is_empty());
        let found_over_ipv4 = snapshot(vec![Seen {
            ipv6: vec!["2001:db8::aaaa".parse().unwrap()],
            ..at("10.0.0.7")
        }]);
        assert!(diff(&before, &found_over_ipv4).is_empty());
        let moved_to_ipv4 = snapshot(vec![at("10.0.0.7")]);
        assert_eq!(
            diff(&before, &moved_to_ipv4)[&at("10.0.0.7").ip],
            Change::Moved {
                from: at("2001:db8::aaaa").ip
            }
        );
    }

    #[test]
    fn ports_are_compared_only_between_like_scans() {
        let before = snapshot(vec![seen(1, Some(1), &[22, 80])]);
        let after = snapshot(vec![seen(1, Some(1), &[80, 443])]);
        assert_eq!(
            diff(&before, &after)[&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
            Change::Ports {
                opened: vec![443],
                closed: vec![22]
            }
        );
        let other_ports = Snapshot {
            ports: "web".to_owned(),
            ..after
        };
        assert!(diff(&before, &other_ports).is_empty());
    }

    #[test]
    fn snapshots_keep_only_hosts_that_were_up() {
        let mut up = Host::new(Ipv4Addr::new(10, 0, 0, 1));
        up.apply(crate::HostPatch::Ping(Ping {
            sent: 2,
            received: 2,
            rtt_ms: 1.5,
            ..Ping::default()
        }));
        let down = Host::new(Ipv4Addr::new(10, 0, 0, 2));
        let snapshot = Snapshot::of("t".to_owned(), "p".to_owned(), 5, [&up, &down]);
        assert_eq!(snapshot.hosts.len(), 1);
        assert_eq!(snapshot.hosts[0].ping, up.ping);
        let json = serde_json::to_string(&snapshot).unwrap();
        assert_eq!(serde_json::from_str::<Snapshot>(&json).unwrap(), snapshot);
    }

    #[test]
    fn snapshots_from_before_pings_were_kept_still_load() {
        let json = r#"{"targets":"t","ports":"p","taken":5,"hosts":[{"ip":"10.0.0.1"}]}"#;
        let snapshot: Snapshot = serde_json::from_str(json).unwrap();
        assert_eq!(snapshot.hosts[0].ping, None);
    }

    #[test]
    fn snapshots_saved_before_ipv6_still_load() {
        let ron = r#"(targets: "t", ports: "p", taken: 5, hosts: [(ip: "10.0.0.1", ports: [22])])"#;
        let snapshot: Snapshot = ron::from_str(ron).unwrap();
        assert_eq!(snapshot.hosts[0].ip, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(snapshot.hosts[0].ipv6.is_empty());
    }
}
