//! `hotaru scan`: a scan in the terminal, with progress on standard error and the results on
//! standard output or in a file.

use std::io::{IsTerminal as _, Write as _};
use std::time::Duration;

use anyhow::Context as _;
use futures::StreamExt as _;
use hotaru_scan::export::{self, Row};
use hotaru_scan::{Host, Options, PortSet, ScanEvent, ScanSpec, Targets, Warning, interfaces};
use indexmap::IndexMap;
use tokio_util::sync::CancellationToken;

use crate::cli::{Ranges, ScanArgs};
use crate::storage::inventory::Inventory;
use crate::storage::ranges;

pub fn run(args: &ScanArgs) -> anyhow::Result<()> {
    let targets = targets(&args.targets)?;
    let ports = PortSet::parse(&args.ports).map_err(anyhow::Error::msg)?;
    let spec = ScanSpec {
        targets,
        ports,
        options: Options {
            method: args.method.into(),
            ping_timeout_ms: args.timeout,
            concurrency: args.concurrency,
            discovery: !args.no_discovery,
            services: !args.no_services,
            resolve_names: !args.no_names,
            ..Options::default()
        },
    };
    let progress = !args.quiet && std::io::stderr().is_terminal();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("cannot start the async runtime")?;
    let hosts = runtime.block_on(scan(spec, progress))?;
    let inventory = Inventory::load();
    let rows: Vec<Row<'_>> = hosts
        .values()
        .filter(|host| args.all || host.alive)
        .map(|host| Row {
            host,
            label: inventory.label(host.ip, host.mac),
        })
        .collect();
    let known = hotaru_scan::device::Known::detect();
    if let Some(path) = &args.output {
        let mut file = std::fs::File::create(path)
            .with_context(|| format!("cannot write {}", path.display()))?;
        export::write(&rows, args.format.into(), &known, &mut file)?;
    } else {
        let mut out = std::io::stdout().lock();
        export::write(&rows, args.format.into(), &known, &mut out)?;
        out.flush()?;
    }
    Ok(())
}

/// The targets named on the command line, a saved range's, or this machine's network.
fn targets(given: &[String]) -> anyhow::Result<Targets> {
    if given.is_empty() {
        let network = interfaces::networks()
            .into_iter()
            .next()
            .context("no network to scan: give targets such as 192.168.1.0/24")?;
        return Ok(network.targets());
    }
    let saved = ranges::load();
    let text = given
        .iter()
        .map(|target| {
            saved
                .iter()
                .find(|range| range.name.eq_ignore_ascii_case(target))
                .map_or(target.as_str(), |range| range.targets.as_str())
        })
        .collect::<Vec<_>>()
        .join(",");
    Targets::parse(&text).map_err(anyhow::Error::msg)
}

async fn scan(spec: ScanSpec, progress: bool) -> anyhow::Result<IndexMap<std::net::IpAddr, Host>> {
    let cancel = CancellationToken::new();
    let interrupt = cancel.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            interrupt.cancel();
        }
    });
    let mut hosts: IndexMap<std::net::IpAddr, Host> = IndexMap::new();
    let mut total = 0;
    let mut probed = 0;
    let mut events = std::pin::pin!(hotaru_scan::scan(spec, cancel));
    while let Some(event) = events.next().await {
        match event {
            ScanEvent::Started { total: count } => total = count,
            ScanEvent::Probed(host) => {
                probed += 1;
                let entry = hosts.entry(host.ip).or_insert_with(|| Host::new(host.ip));
                let earlier = std::mem::replace(entry, *host);
                entry.merge(earlier);
                if progress {
                    let alive = hosts.values().filter(|host| host.alive).count();
                    eprint!("\r\x1b[2KScanned {probed} of {total} · {alive} up");
                }
            }
            ScanEvent::Update(ip, patch) => {
                hosts
                    .entry(ip)
                    .or_insert_with(|| Host::new(ip))
                    .apply(patch);
            }
            ScanEvent::Warning(Warning::IcmpUnavailable) => eprintln!(
                "\rPings are not allowed for this user (net.ipv4.ping_group_range); using TCP and \
                 UDP knocks and ARP. To allow pings:\n{}",
                hotaru_scan::probe::ALLOW_PINGS
            ),
            ScanEvent::Warning(Warning::Unresolved(name)) => {
                eprintln!("\rCannot find {name}.");
            }
            ScanEvent::Warning(Warning::Remote) => eprintln!("\r{}", hotaru_scan::REMOTE_NOTE),
            ScanEvent::Finished { elapsed, cancelled } => {
                if progress {
                    let alive = hosts.values().filter(|host| host.alive).count();
                    eprintln!(
                        "\r\x1b[2K{} {total} addresses in {} · {alive} up",
                        if cancelled {
                            "Stopped after"
                        } else {
                            "Scanned"
                        },
                        seconds(elapsed)
                    );
                }
            }
        }
    }
    hosts.sort_by(|a, _, b, _| a.cmp(b));
    Ok(hosts)
}

fn seconds(elapsed: Duration) -> String {
    format!("{:.1} s", elapsed.as_secs_f32())
}

pub fn ranges(command: Ranges) -> anyhow::Result<()> {
    let saved = ranges::load();
    match command {
        Ranges::List => {
            let width = saved
                .iter()
                .map(|range| range.name.len())
                .max()
                .unwrap_or(0);
            for range in &saved {
                println!("{:<width$}  {}", range.name, range.targets);
            }
        }
        Ranges::Add { name, targets } => {
            Targets::parse(&targets).map_err(anyhow::Error::msg)?;
            ranges::save(&ranges::with(&saved, ranges::Range { name, targets }))
                .map_err(anyhow::Error::msg)?;
        }
        Ranges::Remove { name } => {
            anyhow::ensure!(
                saved.iter().any(|range| range.name == name),
                "no range is called {name}"
            );
            ranges::save(&ranges::without(&saved, &name)).map_err(anyhow::Error::msg)?;
        }
    }
    Ok(())
}

pub fn networks() {
    for network in interfaces::networks() {
        let gateway = network
            .gateway
            .map(|gateway| format!("  via {gateway}"))
            .unwrap_or_default();
        let dns = if network.dns.is_empty() {
            String::new()
        } else {
            let servers: Vec<String> = network.dns.iter().map(ToString::to_string).collect();
            format!("  DNS {}", servers.join(", "))
        };
        println!(
            "{:<12} {}/{}  → {}{gateway}{dns}",
            network.interface,
            network.address,
            network.prefix,
            network.target()
        );
    }
    let Some(tailnet) = hotaru_scan::tailscale::Tailnet::read() else {
        return;
    };
    if let Some(targets) = tailnet.targets() {
        let own = tailnet
            .address
            .map(|address| address.to_string())
            .unwrap_or_default();
        println!("{:<12} {own}  → {targets}", "tailscale");
    }
    for route in &tailnet.routes {
        println!(
            "{:<12} via {}  → {}",
            "tailscale",
            route.via,
            route.target()
        );
    }
}

pub fn wake(mac: &str, broadcast: Option<std::net::Ipv4Addr>) -> anyhow::Result<()> {
    let mac: hotaru_scan::Mac = mac.parse().map_err(anyhow::Error::msg)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime
        .block_on(hotaru_scan::wol::wake(mac, broadcast))
        .context("cannot send the magic packet")?;
    println!("Sent a Wake-on-LAN packet to {mac}.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use hotaru_scan::HostPatch;

    use super::*;

    #[test]
    fn announcements_before_the_probe_are_kept() {
        let ip = Ipv4Addr::new(10, 0, 0, 1);
        let mut earlier = Host::new(ip);
        earlier.apply(HostPatch::Hostname("nas".to_owned()));
        earlier.apply(HostPatch::Seen);
        let mut probed = Host::new(ip);
        probed.merge(earlier);
        assert!(probed.alive);
        assert_eq!(probed.hostname.as_deref(), Some("nas"));
    }

    #[test]
    fn targets_are_parsed() {
        let targets = targets(&["10.0.0.1".to_owned(), "10.0.0.5-6".to_owned()]).unwrap();
        assert_eq!(targets.len(), 3);
        assert!(super::targets(&["not a target!".to_owned()]).is_err());
        assert_eq!(seconds(Duration::from_millis(1500)), "1.5 s");
    }
}
