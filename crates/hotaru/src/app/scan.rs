//! The results of the scan on screen: hosts as they arrive, what changed since the last scan
//! of the same targets, and which rows the table shows in which order.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use hotaru_scan::history::{self, Change, Seen, Snapshot};
use hotaru_scan::{Host, ScanEvent, Warning};
use indexmap::IndexMap;

use crate::storage::inventory::Inventory;
use crate::storage::settings::Filter;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SortKey {
    Ip,
    Name,
    Vendor,
    Mac,
    Ping,
    Ports,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sort {
    pub key: SortKey,
    pub ascending: bool,
}

impl Default for Sort {
    fn default() -> Self {
        Self {
            key: SortKey::Ip,
            ascending: true,
        }
    }
}

impl Sort {
    /// Sorting by the same key again flips the order.
    pub fn by(self, key: SortKey) -> Self {
        Self {
            key,
            ascending: if key == self.key {
                !self.ascending
            } else {
                true
            },
        }
    }
}

#[derive(Debug, Default)]
pub struct Results {
    pub hosts: IndexMap<Ipv4Addr, Host>,
    /// The targets as typed and the ports as keyed, which tie scans together in the history.
    pub targets: String,
    pub ports: String,
    pub total: u64,
    pub probed: u64,
    pub started: Option<Instant>,
    pub elapsed: Duration,
    pub running: bool,
    pub cancelled: bool,
    pub icmp_unavailable: bool,
    pub unresolved: Vec<String>,
    /// The scan to compare with: the last one of the same targets, or one picked in the history.
    pub previous: Option<Snapshot>,
    pub changes: BTreeMap<Ipv4Addr, Change>,
    /// A past scan shown from the history, taken at this time.
    pub past: Option<i64>,
}

impl Results {
    pub fn new(targets: String, ports: String, previous: Option<Snapshot>) -> Self {
        Self {
            targets,
            ports,
            previous,
            running: true,
            started: Some(Instant::now()),
            ..Self::default()
        }
    }

    /// The hosts a past scan found, to look at again, compared with an earlier scan if given.
    pub fn past(snapshot: &Snapshot, baseline: Option<&Snapshot>) -> Self {
        let hosts = snapshot
            .hosts
            .iter()
            .map(|seen| {
                let mut host = Host::new(seen.ip);
                host.alive = true;
                host.ping = seen.ping;
                host.mac = seen.mac;
                host.vendor = seen
                    .mac
                    .and_then(hotaru_scan::oui::vendor)
                    .map(str::to_owned);
                host.hostname.clone_from(&seen.name);
                host.open = seen
                    .ports
                    .iter()
                    .map(|&port| hotaru_scan::host::OpenPort {
                        port,
                        service: None,
                    })
                    .collect();
                (seen.ip, host)
            })
            .collect();
        let mut results = Self {
            hosts,
            targets: snapshot.targets.clone(),
            ports: snapshot.ports.clone(),
            total: snapshot.hosts.len() as u64,
            probed: snapshot.hosts.len() as u64,
            past: Some(snapshot.taken),
            previous: baseline.cloned(),
            ..Self::default()
        };
        results.compare();
        results
    }

    pub fn apply(&mut self, event: ScanEvent) {
        match event {
            ScanEvent::Started { total } => self.total = total,
            ScanEvent::Probed(host) => {
                self.probed += 1;
                let ip = host.ip;
                let earlier = self.hosts.insert(ip, *host);
                if let (Some(earlier), Some(probed)) = (earlier, self.hosts.get_mut(&ip)) {
                    merge(probed, earlier);
                }
                self.note_arrival(ip);
            }
            ScanEvent::Update(ip, patch) => {
                self.hosts
                    .entry(ip)
                    .or_insert_with(|| Host::new(ip))
                    .apply(patch);
                self.note_arrival(ip);
            }
            ScanEvent::Warning(Warning::IcmpUnavailable) => self.icmp_unavailable = true,
            ScanEvent::Warning(Warning::Unresolved(name)) => self.unresolved.push(name),
            ScanEvent::Finished { elapsed, cancelled } => self.finish(elapsed, cancelled),
        }
    }

    /// Marks a host that is up and was not there last time as new, while the scan runs.
    fn note_arrival(&mut self, ip: Ipv4Addr) {
        let (Some(previous), Some(host)) = (&self.previous, self.hosts.get(&ip)) else {
            return;
        };
        if !host.alive || self.changes.contains_key(&ip) {
            return;
        }
        let known = previous
            .hosts
            .iter()
            .any(|seen| match (seen.mac, host.mac) {
                (Some(old), Some(new)) => old == new,
                _ => seen.ip == ip,
            });
        if !known {
            self.changes.insert(ip, Change::New);
        }
    }

    pub fn finish(&mut self, elapsed: Duration, cancelled: bool) {
        self.running = false;
        self.elapsed = elapsed;
        self.cancelled = cancelled;
        if !cancelled {
            self.compare();
        }
    }

    /// Tells what changed since `previous`. Hosts that went away stay in the list, so the user
    /// sees what is missing; their old ports are only in `previous`, not counted as open now.
    fn compare(&mut self) {
        let Some(previous) = &self.previous else {
            return;
        };
        let now = self.snapshot(0);
        self.changes = history::diff(previous, &now);
        for (ip, change) in &self.changes {
            if *change == Change::Gone
                && let Some(seen) = previous.hosts.iter().find(|seen| seen.ip == *ip)
            {
                let host = self.hosts.entry(*ip).or_insert_with(|| Host::new(*ip));
                host.mac = host.mac.or(seen.mac);
                if host.vendor.is_none() {
                    host.vendor = host
                        .mac
                        .and_then(hotaru_scan::oui::vendor)
                        .map(str::to_owned);
                }
                if host.hostname.is_none() {
                    host.hostname.clone_from(&seen.name);
                }
            }
        }
    }

    /// The host as the compared scan saw it: at the same address, or where it moved from.
    pub fn before(&self, ip: Ipv4Addr) -> Option<&Seen> {
        let at = match self.changes.get(&ip) {
            Some(Change::Moved { from }) => *from,
            Some(Change::New) | None => return None,
            Some(_) => ip,
        };
        self.previous
            .as_ref()?
            .hosts
            .iter()
            .find(|seen| seen.ip == at)
    }

    pub fn snapshot(&self, taken: i64) -> Snapshot {
        Snapshot::of(
            self.targets.clone(),
            self.ports.clone(),
            taken,
            self.hosts.values(),
        )
    }

    pub fn alive(&self) -> usize {
        self.hosts.values().filter(|host| host.alive).count()
    }

    pub fn count(&self, filter: Filter) -> usize {
        self.hosts
            .values()
            .filter(|host| self.passes(host, filter))
            .count()
    }

    fn passes(&self, host: &Host, filter: Filter) -> bool {
        match filter {
            Filter::All => true,
            Filter::Alive => host.alive,
            Filter::OpenPorts => !host.open.is_empty(),
            Filter::Changed => self.changes.contains_key(&host.ip),
        }
    }

    /// The addresses to show, filtered, searched and sorted.
    pub fn rows(
        &self,
        filter: Filter,
        search: &str,
        sort: Sort,
        inventory: &Inventory,
    ) -> Vec<Ipv4Addr> {
        let search = search.trim().to_lowercase();
        let mut rows: Vec<&Host> = self
            .hosts
            .values()
            .filter(|host| self.passes(host, filter))
            .filter(|host| search.is_empty() || matches(host, &search, inventory))
            .collect();
        let name = |host: &Host| {
            inventory
                .label(host.ip, host.mac)
                .or(host.name())
                .map(str::to_lowercase)
        };
        rows.sort_by(|a, b| {
            let order = match sort.key {
                SortKey::Ip => a.ip.cmp(&b.ip),
                SortKey::Name => none_last(name(a), name(b)),
                SortKey::Vendor => none_last(a.vendor.clone(), b.vendor.clone()),
                SortKey::Mac => none_last(a.mac, b.mac),
                SortKey::Ping => none_last(rtt(a), rtt(b)),
                SortKey::Ports => b.open.len().cmp(&a.open.len()),
            };
            let order = order.then(a.ip.cmp(&b.ip));
            if sort.ascending {
                order
            } else {
                order.reverse()
            }
        });
        rows.into_iter().map(|host| host.ip).collect()
    }
}

/// Round trip time in microseconds, for sorting.
fn rtt(host: &Host) -> Option<u32> {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    host.ping
        .filter(|ping| ping.received > 0)
        .map(|ping| (ping.rtt_ms * 1000.0) as u32)
}

/// Orders known values first.
fn none_last<T: Ord>(a: Option<T>, b: Option<T>) -> std::cmp::Ordering {
    match (a, b) {
        (Some(a), Some(b)) => a.cmp(&b),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    }
}

fn matches(host: &Host, search: &str, inventory: &Inventory) -> bool {
    let has =
        |value: Option<&str>| value.is_some_and(|value| value.to_lowercase().contains(search));
    host.ip.to_string().contains(search)
        || has(host.name())
        || has(host.hostname.as_deref())
        || has(host.vendor.as_deref())
        || has(host.model().as_deref())
        || has(inventory.label(host.ip, host.mac))
        || host.mac.is_some_and(|mac| mac.to_string().contains(search))
        || host.open_ports().any(|port| port.to_string() == search)
}

/// Keeps what arrived about a host before its probe did, such as a multicast announcement.
fn merge(probed: &mut Host, earlier: Host) {
    probed.alive |= earlier.alive;
    probed.hostname = probed.hostname.take().or(earlier.hostname);
    probed.mdns = probed.mdns.take().or(earlier.mdns);
    probed.upnp = probed.upnp.take().or(earlier.upnp);
    probed.netbios = probed.netbios.take().or(earlier.netbios);
    if probed.open.is_empty() {
        probed.open = earlier.open;
        probed.filtered = earlier.filtered;
    }
    probed.mac = probed.mac.or(earlier.mac);
    probed.vendor = probed.vendor.take().or(earlier.vendor);
}

#[cfg(test)]
mod tests {
    use hotaru_scan::history::Seen;
    use hotaru_scan::host::{HostPatch, Mac, Ping};

    use super::*;

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 0, 0, last)
    }

    fn up(last: u8, rtt: f32) -> ScanEvent {
        let mut host = Host::new(ip(last));
        host.apply(HostPatch::Ping(Ping {
            sent: 1,
            received: 1,
            rtt_ms: rtt,
            ..Ping::default()
        }));
        ScanEvent::Probed(Box::new(host))
    }

    fn previous(hosts: &[u8]) -> Snapshot {
        Snapshot {
            targets: "10.0.0.0/24".to_owned(),
            ports: "common".to_owned(),
            taken: 1,
            hosts: hosts
                .iter()
                .map(|&last| Seen {
                    ip: ip(last),
                    mac: None,
                    name: Some(format!("host-{last}")),
                    ports: vec![],
                    ping: None,
                })
                .collect(),
        }
    }

    #[test]
    fn hosts_arrive_and_new_ones_are_marked() {
        let mut results = Results::new(
            "10.0.0.0/24".to_owned(),
            "common".to_owned(),
            Some(previous(&[1, 2])),
        );
        results.apply(ScanEvent::Started { total: 3 });
        results.apply(up(1, 5.0));
        results.apply(up(3, 1.0));
        results.apply(ScanEvent::Probed(Box::new(Host::new(ip(4)))));
        assert_eq!(results.probed, 3);
        assert_eq!(results.alive(), 2);
        assert_eq!(results.changes.get(&ip(3)), Some(&Change::New));
        assert!(!results.changes.contains_key(&ip(1)));
        results.apply(ScanEvent::Finished {
            elapsed: Duration::from_secs(2),
            cancelled: false,
        });
        assert!(!results.running);
        assert_eq!(results.changes.get(&ip(2)), Some(&Change::Gone));
        assert_eq!(results.hosts[&ip(2)].hostname.as_deref(), Some("host-2"));
        assert!(!results.hosts[&ip(2)].alive);
    }

    #[test]
    fn announcements_before_probes_are_kept() {
        let mut results = Results::default();
        results.apply(ScanEvent::Update(
            ip(7),
            HostPatch::Hostname("tv".to_owned()),
        ));
        results.apply(ScanEvent::Probed(Box::new(Host::new(ip(7)))));
        assert_eq!(results.hosts[&ip(7)].hostname.as_deref(), Some("tv"));
    }

    #[test]
    fn rows_filter_search_and_sort() {
        let mut results = Results::default();
        results.apply(up(9, 1.0));
        results.apply(up(10, 0.5));
        results.apply(ScanEvent::Probed(Box::new(Host::new(ip(2)))));
        results.apply(ScanEvent::Update(
            ip(10),
            HostPatch::Ports {
                open: vec![22],
                filtered: vec![],
            },
        ));
        results.apply(ScanEvent::Update(
            ip(9),
            HostPatch::Mac {
                mac: Mac([0, 0x11, 0x32, 1, 2, 3]),
                vendor: Some("Synology".to_owned()),
            },
        ));
        let inventory = Inventory::default();
        let sort = Sort::default();
        assert_eq!(
            results.rows(Filter::All, "", sort, &inventory),
            [ip(2), ip(9), ip(10)]
        );
        assert_eq!(
            results.rows(Filter::Alive, "", sort, &inventory),
            [ip(9), ip(10)]
        );
        assert_eq!(
            results.rows(Filter::OpenPorts, "", sort, &inventory),
            [ip(10)]
        );
        assert_eq!(results.rows(Filter::All, "syno", sort, &inventory), [ip(9)]);
        assert_eq!(results.rows(Filter::All, "22", sort, &inventory), [ip(10)]);
        let by_ping = sort.by(SortKey::Ping);
        assert_eq!(
            results.rows(Filter::All, "", by_ping, &inventory),
            [ip(10), ip(9), ip(2)]
        );
        let reversed = by_ping.by(SortKey::Ping);
        assert!(!reversed.ascending);
        assert_eq!(results.count(Filter::Alive), 2);
    }

    #[test]
    fn past_scans_come_back_as_hosts() {
        let results = Results::past(&previous(&[1, 5]), None);
        assert_eq!(results.hosts.len(), 2);
        assert!(results.hosts[&ip(5)].alive);
        assert_eq!(results.past, Some(1));
        assert!(!results.running);
    }

    #[test]
    fn past_scans_keep_their_ping() {
        let mut live = Results::new("10.0.0.0/24".to_owned(), "common".to_owned(), None);
        live.apply(up(7, 3.5));
        let past = Results::past(&live.snapshot(1), None);
        let ping = past.hosts[&ip(7)].ping.expect("the ping is kept");
        assert!((ping.rtt_ms - 3.5).abs() < f32::EPSILON);
    }

    fn seen(last: u8, mac: Option<Mac>, ports: &[u16]) -> Seen {
        Seen {
            ip: ip(last),
            mac,
            name: Some(format!("host-{last}")),
            ports: ports.to_vec(),
            ping: None,
        }
    }

    fn taken(at: i64, hosts: Vec<Seen>) -> Snapshot {
        Snapshot {
            taken: at,
            hosts,
            ..previous(&[])
        }
    }

    #[test]
    fn a_past_scan_compared_with_an_earlier_one_tells_what_changed() {
        let synology = Mac([0, 0x11, 0x32, 1, 2, 3]);
        let roamer = Mac([0, 0, 0, 0, 0, 9]);
        let before = taken(
            1,
            vec![
                seen(1, None, &[22, 80]),
                seen(2, Some(synology), &[445]),
                seen(3, Some(roamer), &[]),
            ],
        );
        let after = taken(
            2,
            vec![
                seen(1, None, &[80, 443]),
                seen(8, Some(roamer), &[]),
                seen(9, None, &[]),
            ],
        );
        let results = Results::past(&after, Some(&before));
        assert_eq!(
            results.changes.get(&ip(1)),
            Some(&Change::Ports {
                opened: vec![443],
                closed: vec![22]
            })
        );
        assert_eq!(
            results.changes.get(&ip(8)),
            Some(&Change::Moved { from: ip(3) })
        );
        assert_eq!(results.changes.get(&ip(9)), Some(&Change::New));
        assert_eq!(results.changes.get(&ip(2)), Some(&Change::Gone));

        let gone = &results.hosts[&ip(2)];
        assert!(!gone.alive);
        assert_eq!(gone.vendor.as_deref(), Some("Synology"));
        assert_eq!(gone.hostname.as_deref(), Some("host-2"));
        assert!(gone.open.is_empty(), "old ports are not open now");
        assert_eq!(results.count(Filter::OpenPorts), 1);

        assert_eq!(
            results.before(ip(2)).map(|seen| seen.ports.clone()),
            Some(vec![445])
        );
        assert_eq!(results.before(ip(8)).map(|seen| seen.ip), Some(ip(3)));
        assert_eq!(results.before(ip(1)).map(|seen| seen.ip), Some(ip(1)));
        assert!(results.before(ip(9)).is_none());
    }

    #[test]
    fn a_past_scan_alone_has_no_changes() {
        let results = Results::past(&previous(&[1, 5]), None);
        assert!(results.changes.is_empty());
        assert!(results.before(ip(1)).is_none());
    }
}
