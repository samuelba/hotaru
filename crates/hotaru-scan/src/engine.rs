//! A scan: sweep every address to find who is there, then learn more about each host that
//! answered, while multicast discovery listens in the background. Results stream out as they
//! arrive.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures::{Stream, StreamExt as _};
use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::discover::Announcement;
use crate::host::{Host, HostPatch, Ipv6Scope, Mac};
use crate::interfaces::Link;
use crate::neighbours::{self, Arp, Neighbour};
use crate::ports::{self, PortSet};
use crate::probe::{self, Method, Pinger};
use crate::targets::{Target, Targets};
use crate::{discover, interfaces, oui, resolve, services};

/// How a scan behaves.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Options {
    pub method: Method,
    pub ping_count: u8,
    pub ping_timeout_ms: u32,
    pub port_timeout_ms: u32,
    /// Hosts probed at once.
    pub concurrency: usize,
    /// Sockets open at once across the whole scan.
    pub max_sockets: usize,
    pub resolve_names: bool,
    /// mDNS, SSDP and NetBIOS.
    pub discovery: bool,
    /// Banners, web titles and certificates on open ports.
    pub services: bool,
    /// Ask the local networks being scanned for their IPv6 devices.
    pub ipv6: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            method: Method::Both,
            ping_count: 2,
            ping_timeout_ms: 1000,
            port_timeout_ms: 3000,
            concurrency: 128,
            max_sockets: 512,
            resolve_names: true,
            discovery: true,
            services: true,
            ipv6: true,
        }
    }
}

impl Options {
    fn ping_timeout(&self) -> Duration {
        Duration::from_millis(u64::from(self.ping_timeout_ms.max(50)))
    }

    fn port_timeout(&self) -> Duration {
        Duration::from_millis(u64::from(self.port_timeout_ms.max(50)))
    }
}

/// What to scan and how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanSpec {
    pub targets: Targets,
    pub ports: PortSet,
    pub options: Options,
}

/// What to tell the user about [`Warning::Remote`].
pub const REMOTE_NOTE: &str = "None of these addresses are on this machine's networks, so a \
    router stands between: hardware addresses, vendors and the names devices announce on their \
    own network stay unknown.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Warning {
    /// Pings need `net.ipv4.ping_group_range` to include the user's group; knocks stand in.
    IcmpUnavailable,
    /// A host name that did not resolve.
    Unresolved(String),
    /// None of the targets are on this machine's networks, so a router stands between: their
    /// hardware addresses and what devices announce by multicast stay out of reach.
    Remote,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ScanEvent {
    /// How many hosts the scan probes. Sent again with a larger total when IPv6 devices turn up
    /// on the local network.
    Started {
        total: u64,
    },
    /// A host was probed, whether it answered or not.
    Probed(Box<Host>),
    /// More about a host, which may not have been probed yet.
    Update(IpAddr, HostPatch),
    Warning(Warning),
    Finished {
        elapsed: Duration,
        cancelled: bool,
    },
}

/// How long multicast discovery listens.
const DISCOVERY_WINDOW: Duration = Duration::from_secs(4);
/// How long devices get to answer an IPv6 echo sent to all of them.
const IPV6_WINDOW: Duration = Duration::from_secs(2);
const NAME_TIMEOUT: Duration = Duration::from_secs(4);
const NETBIOS_TIMEOUT: Duration = Duration::from_millis(1500);
const SERVICE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long Linux takes by default to check an old neighbour entry once traffic flows: a
/// 5 s delay, then 3 unicast ARP probes 1 s apart.
const ARP_VERDICT: Duration = Duration::from_secs(9);

/// Runs a scan as a stream of events. The scan starts on the first poll, so the stream must be
/// polled from a tokio runtime, and stops when `cancel` fires or the stream is dropped.
pub fn scan(spec: ScanSpec, cancel: CancellationToken) -> impl Stream<Item = ScanEvent> + Send {
    let (events, mut receiver) = mpsc::channel(1024);
    let guard = cancel.clone().drop_guard();
    let start = futures::stream::once(async move {
        tokio::spawn(run(spec, cancel, events));
    })
    .filter_map(|()| async { None });
    let mut finished = false;
    let rest = futures::stream::poll_fn(move |context| {
        let _keep = &guard;
        if finished {
            return std::task::Poll::Ready(None);
        }
        let event = receiver.poll_recv(context);
        finished = matches!(
            event,
            std::task::Poll::Ready(Some(ScanEvent::Finished { .. }))
        );
        event
    });
    start.chain(rest)
}

/// Runs a scan, sending its events to `events`.
pub async fn run(spec: ScanSpec, cancel: CancellationToken, events: mpsc::Sender<ScanEvent>) {
    let began = Instant::now();
    let outcome = tokio::select! {
        () = cancel.cancelled() => None,
        () = sweep(spec, events.clone()) => Some(()),
    };
    let _ = events
        .send(ScanEvent::Finished {
            elapsed: began.elapsed(),
            cancelled: outcome.is_none(),
        })
        .await;
}

/// Shared by the tasks of one scan.
struct Context {
    spec: ScanSpec,
    events: mpsc::Sender<ScanEvent>,
    pinger: Option<Pinger>,
    sockets: Semaphore,
    own: Vec<(IpAddr, Option<Mac>)>,
    neighbours: Neighbours,
    enriched: Mutex<HashSet<IpAddr>>,
    /// The names tailscaled knows its peers by, which reverse DNS finds only with `MagicDNS`.
    tailnet: HashMap<IpAddr, String>,
}

impl Context {
    async fn send(&self, event: ScanEvent) {
        let _ = self.events.send(event).await;
    }

    async fn update(&self, ip: IpAddr, patch: HostPatch) {
        self.send(ScanEvent::Update(ip, patch)).await;
    }

    /// Adds `address` to the IPv6 addresses of the host at `host`.
    async fn attach(&self, host: IpAddr, address: Ipv6Addr) {
        self.update(host, HostPatch::Ipv6(address)).await;
    }

    /// Claims `ip` for enrichment; false when it was already claimed.
    fn claim(&self, ip: IpAddr) -> bool {
        self.enriched.lock().is_ok_and(|mut set| set.insert(ip))
    }
}

/// Resolves the names among the targets, adding their addresses to `addresses` and the
/// targets. A name with both kinds of address is scanned at its IPv4 one; the IPv6 ones are
/// returned to join it.
async fn resolve_names(
    spec: &mut ScanSpec,
    addresses: &mut Vec<IpAddr>,
    events: &mpsc::Sender<ScanEvent>,
) -> Vec<(IpAddr, Ipv6Addr)> {
    let mut also = Vec::new();
    for name in spec.targets.names().map(str::to_owned).collect::<Vec<_>>() {
        let resolved = resolve::forward(name.clone()).await;
        if resolved.is_empty() {
            let _ = events
                .send(ScanEvent::Warning(Warning::Unresolved(name)))
                .await;
        }
        let ipv4 = resolved.iter().copied().find(IpAddr::is_ipv4);
        for address in resolved {
            if let (Some(ipv4), IpAddr::V6(address)) = (ipv4, address) {
                also.push((ipv4, address));
            } else if !addresses.contains(&address) {
                addresses.push(address);
                spec.targets.0.push(Target::Range {
                    start: address,
                    end: address,
                });
            }
        }
    }
    also
}

/// What multicast discovery heard, once it ends.
#[derive(Debug, Default)]
struct Heard {
    /// The addresses in the targets that announced themselves.
    seen: HashSet<IpAddr>,
    /// IPv6 addresses on the links outside the targets that devices announced. Devices announce
    /// stale addresses too, so these only count once they answer.
    claimed: Vec<Ipv6Addr>,
    /// What devices announced from addresses outside the targets only, to tell their rows.
    said: Vec<(Ipv6Addr, HostPatch)>,
}

/// Passes on what discovery hears about the targets right away, and keeps the IPv6 addresses
/// outside them until it is known which devices they belong to.
fn forward_announcements(
    context: Arc<Context>,
    links: Vec<Link>,
    mut announcements: mpsc::Receiver<Announcement>,
) -> AbortOnDrop<Heard> {
    AbortOnDrop(tokio::spawn(async move {
        let mut heard = Heard::default();
        let targets = &context.spec.targets;
        while let Some(Announcement { addresses, patch }) = announcements.recv().await {
            let (targeted, others): (Vec<IpAddr>, Vec<IpAddr>) = addresses
                .into_iter()
                .partition(|address| targets.contains(*address));
            let others: Vec<Ipv6Addr> = others
                .into_iter()
                .filter_map(|address| match address {
                    IpAddr::V6(address) if links.iter().any(|link| link.has(address)) => {
                        Some(address)
                    }
                    _ => None,
                })
                .collect();
            if targeted.is_empty() {
                heard
                    .said
                    .extend(others.iter().map(|address| (*address, patch.clone())));
            }
            heard.claimed.extend(others);
            for ip in targeted {
                heard.seen.insert(ip);
                context.update(ip, patch.clone()).await;
            }
        }
        heard
    }))
}

async fn sweep(mut spec: ScanSpec, events: mpsc::Sender<ScanEvent>) {
    let mut addresses = spec.targets.addresses();
    let also = resolve_names(&mut spec, &mut addresses, &events).await;
    for (address, zone) in spec.targets.zones() {
        crate::scope::remember_zone(address, zone);
    }
    let total = addresses.len() as u64;
    let _ = events.send(ScanEvent::Started { total }).await;
    if let Err(error) = rlimit::increase_nofile_limit(u64::MAX) {
        tracing::debug!(%error, "cannot raise the open file limit");
    }

    let pinger = pinger(&mut spec, &events).await;
    let machine = interfaces::Machine::read();
    if !addresses.is_empty() && !machine.is_local(&spec.targets) {
        let _ = events.send(ScanEvent::Warning(Warning::Remote)).await;
    }
    // Multicast stays on its link, so the SSDP search goes out on each network scanned.
    let ssdp_from: Vec<Ipv4Addr> = machine
        .networks
        .iter()
        .filter(|network| network.covered_by(&spec.targets))
        .map(|network| network.address)
        .collect();
    let own = machine.own_addresses();
    let links: Vec<Link> = machine
        .links
        .into_iter()
        .filter(|link| spec.options.ipv6 && link.covered_by(&spec.targets))
        .collect();
    let context = Arc::new(Context {
        sockets: Semaphore::new(spec.options.max_sockets.max(16)),
        neighbours: Neighbours::default(),
        enriched: Mutex::new(HashSet::new()),
        tailnet: tailnet_names(&spec).await,
        own,
        pinger,
        events,
        spec,
    });
    for (ipv4, address) in also {
        context.attach(ipv4, address).await;
    }

    let mut neighbours6 = {
        let links = links.clone();
        AbortOnDrop(tokio::spawn(async move {
            discover::ipv6::ask(&links, IPV6_WINDOW).await
        }))
    };
    let (announced, announcements) = mpsc::channel(256);
    let discovery = context.spec.options.discovery.then(|| {
        AbortOnDrop(tokio::spawn(discover::listen(
            DISCOVERY_WINDOW,
            ssdp_from,
            announced,
        )))
    });
    let mut forward = forward_announcements(context.clone(), links.clone(), announcements);

    let mut enrichment = JoinSet::new();
    let mut by_mac: HashMap<Mac, IpAddr> = HashMap::new();
    let concurrency = context.spec.options.concurrency.max(1);
    let mut probes = futures::stream::iter(addresses)
        .map(|ip| probe_host(context.clone(), ip, None))
        .buffer_unordered(concurrency);
    while let Some(host) = probes.next().await {
        if host.alive
            && let Some(mac) = host.mac
        {
            let known = by_mac.entry(mac).or_insert(host.ip);
            if known.is_ipv6() && host.ip.is_ipv4() {
                *known = host.ip;
            }
        }
        report(&context, host, &mut enrichment).await;
    }
    drop(probes);

    if let Some(mut discovery) = discovery {
        let _ = (&mut discovery.0).await;
    }
    let heard = (&mut forward.0).await.unwrap_or_default();
    let answered = (&mut neighbours6.0).await.unwrap_or_default();
    // Devices that already know this machine answer the echo without asking for it, which
    // leaves no trace when a firewall drops the answer; they are asked one by one instead.
    let mut claimed = heard.claimed;
    claimed.extend(discover::ipv6::remembered(&links));
    let placement = place_ipv6(&context, &by_mac, answered, claimed).await;
    place(&context, placement, heard.said, total, &mut enrichment).await;

    // Hosts that ignored the probes but announced themselves still get looked at.
    for ip in heard.seen {
        if context.claim(ip) {
            enrichment.spawn(enrich(context.clone(), ip));
        }
    }
    while enrichment.join_next().await.is_some() {}
}

/// The pinger, when the scan pings and this process may; otherwise the scan knocks instead and
/// says why.
async fn pinger(spec: &mut ScanSpec, events: &mpsc::Sender<ScanEvent>) -> Option<Pinger> {
    if !spec.options.method.uses_icmp() {
        return None;
    }
    let pinger = Pinger::new();
    if pinger.is_available() {
        return Some(pinger);
    }
    let _ = events
        .send(ScanEvent::Warning(Warning::IcmpUnavailable))
        .await;
    spec.options.method = Method::Tcp;
    None
}

/// The names tailscaled knows the scanned peers by, when names are looked up and the scan reaches
/// into the tailnet.
async fn tailnet_names(spec: &ScanSpec) -> HashMap<IpAddr, String> {
    if !spec.options.resolve_names || !crate::tailscale::reaches_tailnet(&spec.targets) {
        return HashMap::new();
    }
    tokio::task::spawn_blocking(crate::tailscale::Tailnet::read)
        .await
        .ok()
        .flatten()
        .map(|tailnet| tailnet.names())
        .unwrap_or_default()
}

/// Sends a probed host on, and looks closer at it when it is there.
async fn report(context: &Arc<Context>, host: Host, enrichment: &mut JoinSet<()>) {
    let (ip, alive) = (host.ip, host.alive);
    context.send(ScanEvent::Probed(Box::new(host))).await;
    if alive && context.claim(ip) {
        enrichment.spawn(enrich(context.clone(), ip));
    }
}

/// A device seen only over IPv6.
#[derive(Debug, PartialEq, Eq)]
struct Row {
    /// The address the row goes by: the widest one.
    address: Ipv6Addr,
    others: Vec<Ipv6Addr>,
    mac: Option<Mac>,
}

/// Where the IPv6 addresses found on the links go.
#[derive(Debug, Default, PartialEq, Eq)]
struct Placement {
    /// Addresses of devices the scan already has a row for.
    attach: Vec<(IpAddr, Ipv6Addr)>,
    rows: Vec<Row>,
}

/// Matches the IPv6 addresses that answered on the links, the announced ones that answer when
/// reached now, and this machine's own, to devices by hardware address.
async fn place_ipv6(
    context: &Arc<Context>,
    by_mac: &HashMap<Mac, IpAddr>,
    answered: Vec<Ipv6Addr>,
    mut claimed: Vec<Ipv6Addr>,
) -> Placement {
    let targets = &context.spec.targets;
    claimed
        .retain(|address| !targets.contains(IpAddr::V6(*address)) && !answered.contains(address));
    claimed.sort_unstable();
    claimed.dedup();
    let reached = reach(context, &claimed).await;
    let table = neighbours::table();
    let mut found: Vec<Ipv6Addr> = answered
        .into_iter()
        .filter(|address| !targets.contains(IpAddr::V6(*address)))
        .chain(confirmed(&table, claimed, &reached))
        .collect();
    found.sort_unstable();
    found.dedup();
    // This machine's IPv6 addresses only join its row when it is in the scan already.
    let own = context.own.iter().filter_map(|(ip, mac)| match (ip, mac) {
        (IpAddr::V6(address), Some(mac)) if by_mac.contains_key(mac) => {
            Some((*address, Some(*mac)))
        }
        _ => None,
    });
    let found = found.into_iter().map(|address| {
        let mac = neighbours::lookup(&table, IpAddr::V6(address)).map(|entry| entry.mac);
        (address, mac)
    });
    placement(by_mac, own.chain(found))
}

/// Pings or knocks on each address once, a few at a time, returning those that answered. The
/// neighbour table learns their hardware addresses on the way.
async fn reach(context: &Arc<Context>, addresses: &[Ipv6Addr]) -> HashSet<Ipv6Addr> {
    let timeout = context.spec.options.ping_timeout();
    let ips: Vec<IpAddr> = addresses.iter().copied().map(IpAddr::V6).collect();
    futures::stream::iter(ips)
        .map(|ip| {
            let context = context.clone();
            async move {
                let answered = match &context.pinger {
                    Some(pinger) => pinger
                        .ping(ip, 1, timeout)
                        .await
                        .is_some_and(|ping| ping.received > 0),
                    None => probe::knock(ip, timeout, &context.sockets).await,
                };
                match ip {
                    IpAddr::V6(address) if answered => Some(address),
                    _ => None,
                }
            }
        })
        .buffer_unordered(context.spec.options.concurrency.max(1))
        .filter_map(std::future::ready)
        .collect()
        .await
}

/// The claimed addresses that answered just now, or that the neighbour table calls reachable.
fn confirmed<'a>(
    table: &'a [Neighbour],
    claimed: Vec<Ipv6Addr>,
    reached: &'a HashSet<Ipv6Addr>,
) -> impl Iterator<Item = Ipv6Addr> + 'a {
    claimed.into_iter().filter(|address| {
        reached.contains(address)
            || neighbours::lookup(table, IpAddr::V6(*address))
                .is_some_and(|entry| entry.arp == Arp::Answered)
    })
}

/// The pure part of [`place_ipv6`].
fn placement(
    by_mac: &HashMap<Mac, IpAddr>,
    found: impl IntoIterator<Item = (Ipv6Addr, Option<Mac>)>,
) -> Placement {
    let mut placement = Placement::default();
    let mut devices: BTreeMap<Mac, Vec<Ipv6Addr>> = BTreeMap::new();
    for (address, mac) in found {
        match mac.map(|mac| (mac, by_mac.get(&mac))) {
            Some((_, Some(host))) => placement.attach.push((*host, address)),
            Some((mac, None)) => devices.entry(mac).or_default().push(address),
            None => placement.rows.push(Row {
                address,
                others: Vec::new(),
                mac: None,
            }),
        }
    }
    for (mac, mut addresses) in devices {
        addresses.sort_unstable_by_key(Ipv6Scope::rank);
        addresses.dedup();
        let address = addresses.remove(0);
        placement.rows.push(Row {
            address,
            others: addresses,
            mac: Some(mac),
        });
    }
    placement
}

/// Sends what [`placement`] decided: more addresses for known hosts, and new rows for devices
/// seen only over IPv6, which answered and so are there.
async fn place(
    context: &Arc<Context>,
    placement: Placement,
    heard: Vec<(Ipv6Addr, HostPatch)>,
    total: u64,
    enrichment: &mut JoinSet<()>,
) {
    let mut owner: HashMap<Ipv6Addr, IpAddr> = HashMap::new();
    for (host, address) in placement.attach {
        owner.insert(address, host);
        context.attach(host, address).await;
    }
    for row in &placement.rows {
        for address in std::iter::once(&row.address).chain(&row.others) {
            owner.insert(*address, IpAddr::V6(row.address));
        }
    }
    if !placement.rows.is_empty() {
        let total = total + placement.rows.len() as u64;
        context.send(ScanEvent::Started { total }).await;
    }
    let concurrency = context.spec.options.concurrency.max(1);
    let mut probes = futures::stream::iter(placement.rows)
        .map(|row| {
            let context = context.clone();
            async move {
                let mut host = probe_host(context, IpAddr::V6(row.address), row.mac).await;
                host.apply(HostPatch::Seen);
                for address in row.others {
                    host.apply(HostPatch::Ipv6(address));
                }
                host
            }
        })
        .buffer_unordered(concurrency);
    while let Some(host) = probes.next().await {
        report(context, host, enrichment).await;
    }
    for (address, patch) in heard {
        if let Some(host) = owner.get(&address) {
            context.update(*host, patch).await;
        }
    }
}

/// Pings and knocks on `ip`, and learns its hardware address unless `mac` already tells it.
async fn probe_host(context: Arc<Context>, ip: IpAddr, mac: Option<Mac>) -> Host {
    let options = &context.spec.options;
    let timeout = options.ping_timeout();
    let ping = async {
        match &context.pinger {
            Some(pinger) => pinger.ping(ip, options.ping_count.max(1), timeout).await,
            None => None,
        }
    };
    let knock =
        async { options.method.uses_tcp() && probe::knock(ip, timeout, &context.sockets).await };
    let began = Instant::now();
    let (ping, knocked) = tokio::join!(ping, knock);
    let mut host = Host::new(ip);
    if let Some(ping) = ping {
        host.apply(HostPatch::Ping(ping));
    }
    if knocked {
        host.apply(HostPatch::Seen);
    }
    let own = context.own.iter().find(|(address, _)| *address == ip);
    let mac = match (own, mac) {
        (Some((_, mac)), _) => {
            host.apply(HostPatch::Seen);
            *mac
        }
        (None, Some(mac)) => Some(mac),
        (None, None) if host.alive => context.neighbours.lookup(ip).map(|entry| entry.mac),
        (None, None) => context.neighbours.answered(ip, began + ARP_VERDICT).await,
    };
    if let Some(mac) = mac {
        host.apply(HostPatch::Mac {
            mac,
            vendor: oui::vendor(mac).map(str::to_owned),
        });
    }
    host
}

/// Learns names, ports and services of a host that is there.
async fn enrich(context: Arc<Context>, ip: IpAddr) {
    let options = &context.spec.options;
    let name = async {
        if !options.resolve_names {
            return;
        }
        let name = match context.tailnet.get(&ip) {
            Some(name) => Some(name.clone()),
            None => resolve::reverse(ip, NAME_TIMEOUT).await,
        };
        if let Some(name) = name {
            context.update(ip, HostPatch::Hostname(name)).await;
        }
    };
    let netbios = async {
        if options.discovery
            && let IpAddr::V4(ipv4) = ip
            && let Some(netbios) = discover::netbios::query(ipv4, NETBIOS_TIMEOUT).await
        {
            context.update(ip, HostPatch::NetBios(netbios)).await;
        }
    };
    let ports = async {
        if context.spec.ports.is_empty() {
            return;
        }
        let (open, filtered) = ports::scan(
            ip,
            &context.spec.ports,
            options.port_timeout(),
            &context.sockets,
        )
        .await;
        context
            .update(
                ip,
                HostPatch::Ports {
                    open: open.clone(),
                    filtered,
                },
            )
            .await;
        if options.services {
            let detections = open.into_iter().map(|port| {
                let context = context.clone();
                async move {
                    let Ok(_permit) = context.sockets.acquire().await else {
                        return;
                    };
                    if let Some(service) = services::detect(ip, port, SERVICE_TIMEOUT).await {
                        context
                            .update(ip, HostPatch::Service { port, service })
                            .await;
                    }
                }
            });
            futures::future::join_all(detections).await;
        }
    };
    tokio::join!(name, netbios, ports);
}

/// A task that ends with the scan that started it.
struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The kernel's neighbour table, read at most a few times a second however many hosts ask.
#[derive(Default)]
struct Neighbours(Mutex<Option<(Instant, Vec<Neighbour>)>>);

impl Neighbours {
    const FRESH: Duration = Duration::from_millis(250);

    fn lookup(&self, ip: IpAddr) -> Option<Neighbour> {
        let mut table = self.0.lock().ok()?;
        if table
            .as_ref()
            .is_none_or(|(read, _)| read.elapsed() > Self::FRESH)
        {
            *table = Some((Instant::now(), neighbours::table()));
        }
        neighbours::lookup(&table.as_ref()?.1, ip)
    }

    /// The hardware address of a host that answered ARP, which some do while ignoring the rest.
    /// An entry left from before is only believed once the kernel has checked it again, which
    /// it does a few seconds after the probes sent traffic its way.
    async fn answered(&self, ip: IpAddr, deadline: Instant) -> Option<Mac> {
        loop {
            let entry = self.lookup(ip)?;
            match entry.arp {
                Arp::Answered => return Some(entry.mac),
                Arp::Pending if Instant::now() < deadline => tokio::time::sleep(Self::FRESH).await,
                Arp::Pending | Arp::Silent => return None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt as _;
    use tokio::net::TcpListener;

    use super::*;
    use crate::ports::Preset;

    fn spec(targets: &str, ports: PortSet) -> ScanSpec {
        ScanSpec {
            targets: Targets::parse(targets).unwrap(),
            ports,
            options: Options {
                discovery: false,
                resolve_names: false,
                ping_timeout_ms: 500,
                ..Options::default()
            },
        }
    }

    async fn collect(spec: ScanSpec) -> Vec<ScanEvent> {
        scan(spec, CancellationToken::new()).collect().await
    }

    #[tokio::test]
    async fn localhost_is_found_with_its_open_port_and_service() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let _ = socket.write_all(b"SSH-2.0-test\r\n").await;
            }
        });
        let events = collect(spec("127.0.0.1", PortSet::from(&[port][..]))).await;
        assert_eq!(events.first(), Some(&ScanEvent::Started { total: 1 }));
        let mut host = Host::new(std::net::Ipv4Addr::LOCALHOST);
        for event in &events {
            match event {
                ScanEvent::Probed(probed) => host = (**probed).clone(),
                ScanEvent::Update(_, patch) => host.apply(patch.clone()),
                _ => {}
            }
        }
        assert!(host.alive);
        assert_eq!(host.open_ports().collect::<Vec<_>>(), [port]);
        assert_eq!(host.service(port).unwrap().summary(), "SSH-2.0-test");
        assert!(matches!(
            events.last(),
            Some(ScanEvent::Finished {
                cancelled: false,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn every_address_is_reported_once() {
        let events = collect(spec("127.0.0.1-127.0.0.4", PortSet::default())).await;
        let probed: HashSet<_> = events
            .iter()
            .filter_map(|event| match event {
                ScanEvent::Probed(host) => Some(host.ip),
                _ => None,
            })
            .collect();
        assert_eq!(probed.len(), 4);
    }

    #[tokio::test]
    async fn ipv6_hosts_are_scanned_like_ipv4_ones() {
        let Ok(listener) = TcpListener::bind("[::1]:0").await else {
            return;
        };
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let _ = socket.write_all(b"SSH-2.0-six\r\n").await;
            }
        });
        let events = collect(spec("127.0.0.1, ::1", PortSet::from(&[port][..]))).await;
        assert_eq!(events.first(), Some(&ScanEvent::Started { total: 2 }));
        let mut host = Host::new(Ipv6Addr::LOCALHOST);
        for event in &events {
            match event {
                ScanEvent::Probed(probed) if probed.ip == host.ip => host = (**probed).clone(),
                ScanEvent::Update(ip, patch) if *ip == host.ip => host.apply(patch.clone()),
                _ => {}
            }
        }
        assert!(host.alive);
        assert_eq!(host.service(port).unwrap().summary(), "SSH-2.0-six");
    }

    #[test]
    fn announced_addresses_count_only_when_they_answer_now() {
        let v6 = |text: &str| text.parse::<Ipv6Addr>().unwrap();
        let entry = |ip: &str, arp| Neighbour {
            ip: IpAddr::V6(v6(ip)),
            mac: Mac([2; 6]),
            arp,
            interface: 2,
            quiet_for: None,
        };
        let table = [
            entry("fe80::1", Arp::Answered),
            entry("fe80::2", Arp::Pending),
            entry("fe80::3", Arp::Silent),
        ];
        let claimed = ["fe80::1", "fe80::2", "fe80::3", "fe80::4"]
            .map(v6)
            .to_vec();
        let reached = HashSet::from([v6("fe80::4")]);
        assert_eq!(
            confirmed(&table, claimed, &reached).collect::<Vec<_>>(),
            [v6("fe80::1"), v6("fe80::4")]
        );
    }

    #[test]
    fn ipv6_addresses_join_the_device_with_the_same_hardware_address() {
        let mac = |byte| Mac([2, 0, 0, 0, 0, byte]);
        let v6 = |text: &str| text.parse::<Ipv6Addr>().unwrap();
        let router = IpAddr::from([192, 168, 1, 1]);
        let by_mac = HashMap::from([(mac(1), router)]);
        let found = [
            (v6("fe80::1"), Some(mac(1))),
            (v6("fe80::2"), Some(mac(2))),
            (v6("fd00::2"), Some(mac(2))),
            (v6("2001:db8::2"), Some(mac(2))),
            (v6("2001:db8::9"), None),
        ];
        assert_eq!(
            placement(&by_mac, found),
            Placement {
                attach: vec![(router, v6("fe80::1"))],
                rows: vec![
                    Row {
                        address: v6("2001:db8::9"),
                        others: vec![],
                        mac: None,
                    },
                    Row {
                        address: v6("2001:db8::2"),
                        others: vec![v6("fd00::2"), v6("fe80::2")],
                        mac: Some(mac(2)),
                    },
                ],
            }
        );
    }

    #[tokio::test]
    async fn unknown_names_are_warned_about() {
        let events = collect(spec("no-such-host.invalid", PortSet::default())).await;
        assert!(events.contains(&ScanEvent::Warning(Warning::Unresolved(
            "no-such-host.invalid".to_owned()
        ))));
        assert!(events.contains(&ScanEvent::Started { total: 0 }));
    }

    #[tokio::test]
    async fn cancelling_ends_the_scan_quickly() {
        let cancel = CancellationToken::new();
        // TEST-NET-1 addresses never answer, so this would take a while.
        let mut spec = spec("192.0.2.0/24", Preset::Common.ports());
        spec.options.concurrency = 4;
        let stream = scan(spec, cancel.clone());
        tokio::pin!(stream);
        assert!(matches!(
            stream.next().await,
            Some(ScanEvent::Started { .. })
        ));
        let began = Instant::now();
        cancel.cancel();
        let mut last = None;
        while let Some(event) = stream.next().await {
            last = Some(event);
        }
        assert!(began.elapsed() < Duration::from_secs(2));
        assert!(matches!(
            last,
            Some(ScanEvent::Finished {
                cancelled: true,
                ..
            })
        ));
    }
}
