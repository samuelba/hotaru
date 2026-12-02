//! A scan: sweep every address to find who is there, then learn more about each host that
//! answered, while multicast discovery listens in the background. Results stream out as they
//! arrive.

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures::{Stream, StreamExt as _};
use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::host::{Host, HostPatch, Mac};
use crate::neighbours::{self, Arp, Neighbour};
use crate::ports::{self, PortSet};
use crate::probe::{self, Method, Pinger};
use crate::targets::{Target, Targets};
use crate::{discover, interfaces, oui, resolve, services};

/// How a scan behaves.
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
}

impl Default for Options {
    fn default() -> Self {
        Self {
            method: Method::Both,
            ping_count: 2,
            ping_timeout_ms: 1000,
            port_timeout_ms: 800,
            concurrency: 128,
            max_sockets: 512,
            resolve_names: true,
            discovery: true,
            services: true,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Warning {
    /// Pings need `net.ipv4.ping_group_range` to include the user's group; TCP knocks stand in.
    IcmpUnavailable,
    /// A host name that did not resolve.
    Unresolved(String),
}

#[derive(Debug, Clone, PartialEq)]
pub enum ScanEvent {
    Started {
        total: u64,
    },
    /// A host was probed, whether it answered or not.
    Probed(Box<Host>),
    /// More about a host, which may not have been probed yet.
    Update(Ipv4Addr, HostPatch),
    Warning(Warning),
    Finished {
        elapsed: Duration,
        cancelled: bool,
    },
}

/// How long multicast discovery listens.
const DISCOVERY_WINDOW: Duration = Duration::from_secs(4);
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
    own: Vec<(Ipv4Addr, Option<Mac>)>,
    neighbours: Neighbours,
    enriched: Mutex<HashSet<Ipv4Addr>>,
}

impl Context {
    async fn send(&self, event: ScanEvent) {
        let _ = self.events.send(event).await;
    }

    async fn update(&self, ip: Ipv4Addr, patch: HostPatch) {
        self.send(ScanEvent::Update(ip, patch)).await;
    }

    /// Claims `ip` for enrichment; false when it was already claimed.
    fn claim(&self, ip: Ipv4Addr) -> bool {
        self.enriched.lock().is_ok_and(|mut set| set.insert(ip))
    }
}

async fn sweep(mut spec: ScanSpec, events: mpsc::Sender<ScanEvent>) {
    let mut addresses = spec.targets.addresses();
    for name in spec.targets.names().map(str::to_owned).collect::<Vec<_>>() {
        let resolved = resolve::forward(name.clone()).await;
        if resolved.is_empty() {
            let _ = events
                .send(ScanEvent::Warning(Warning::Unresolved(name)))
                .await;
        }
        for address in resolved {
            if !addresses.contains(&address) {
                addresses.push(address);
                spec.targets.0.push(Target::Range {
                    start: address,
                    end: address,
                });
            }
        }
    }
    let total = addresses.len() as u64;
    let _ = events.send(ScanEvent::Started { total }).await;
    if let Err(error) = rlimit::increase_nofile_limit(u64::MAX) {
        tracing::debug!(%error, "cannot raise the open file limit");
    }

    let mut pinger = None;
    if spec.options.method.uses_icmp() {
        let candidate = Pinger::new();
        if candidate.is_available() {
            pinger = Some(candidate);
        } else {
            let _ = events
                .send(ScanEvent::Warning(Warning::IcmpUnavailable))
                .await;
            spec.options.method = Method::Tcp;
        }
    }
    let context = Arc::new(Context {
        sockets: Semaphore::new(spec.options.max_sockets.max(16)),
        own: interfaces::own_addresses(),
        neighbours: Neighbours::default(),
        enriched: Mutex::new(HashSet::new()),
        pinger,
        events,
        spec,
    });

    let (patches, mut discovered) = mpsc::channel::<(Ipv4Addr, HostPatch)>(256);
    let discovery = context.spec.options.discovery.then(|| {
        AbortOnDrop(tokio::spawn(discover::listen(
            DISCOVERY_WINDOW,
            context.spec.targets.clone(),
            patches,
        )))
    });
    let mut seen = HashSet::new();
    let forward = {
        let context = context.clone();
        AbortOnDrop(tokio::spawn(async move {
            while let Some((ip, patch)) = discovered.recv().await {
                seen.insert(ip);
                context.update(ip, patch).await;
            }
            seen
        }))
    };

    let mut enrichment = JoinSet::new();
    let concurrency = context.spec.options.concurrency.max(1);
    let mut probes = futures::stream::iter(addresses)
        .map(|ip| probe_host(context.clone(), ip))
        .buffer_unordered(concurrency);
    while let Some(host) = probes.next().await {
        let alive = host.alive;
        let ip = host.ip;
        context.send(ScanEvent::Probed(Box::new(host))).await;
        if alive && context.claim(ip) {
            enrichment.spawn(enrich(context.clone(), ip));
        }
    }
    drop(probes);

    if let Some(mut discovery) = discovery {
        let _ = (&mut discovery.0).await;
    }
    // Hosts that ignored the probes but announced themselves still get looked at.
    let mut forward = forward;
    let seen = (&mut forward.0).await.unwrap_or_default();
    for ip in seen {
        if context.claim(ip) {
            enrichment.spawn(enrich(context.clone(), ip));
        }
    }
    while enrichment.join_next().await.is_some() {}
}

async fn probe_host(context: Arc<Context>, ip: Ipv4Addr) -> Host {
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
    let mac = match own {
        Some((_, mac)) => {
            host.apply(HostPatch::Seen);
            *mac
        }
        None if host.alive => context.neighbours.lookup(ip).map(|entry| entry.mac),
        None => context.neighbours.answered(ip, began + ARP_VERDICT).await,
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
async fn enrich(context: Arc<Context>, ip: Ipv4Addr) {
    let options = &context.spec.options;
    let name = async {
        if options.resolve_names
            && let Some(name) = resolve::reverse(ip, NAME_TIMEOUT).await
        {
            context.update(ip, HostPatch::Hostname(name)).await;
        }
    };
    let netbios = async {
        if options.discovery
            && let Some(netbios) = discover::netbios::query(ip, NETBIOS_TIMEOUT).await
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

    fn lookup(&self, ip: Ipv4Addr) -> Option<Neighbour> {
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
    async fn answered(&self, ip: Ipv4Addr, deadline: Instant) -> Option<Mac> {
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
        let mut host = Host::new(Ipv4Addr::LOCALHOST);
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
