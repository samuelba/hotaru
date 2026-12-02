//! Multicast DNS (Bonjour / Avahi): devices announce their names, models and services.

use std::collections::HashSet;
use std::net::IpAddr;
use std::time::Duration;

use mdns_sd::{ScopedIp, ServiceDaemon, ServiceEvent, instance_name_unescaped};
use tokio::sync::mpsc;

use crate::host::Mdns;

const META_QUERY: &str = "_services._dns-sd._udp.local.";
/// Service types browsed at most, however many the network announces.
const MAX_TYPES: usize = 64;

/// Asked for straight away, before the meta query names every type on the network.
const COMMON: &[&str] = &[
    "_airplay._tcp.local.",
    "_companion-link._tcp.local.",
    "_device-info._tcp.local.",
    "_googlecast._tcp.local.",
    "_hap._tcp.local.",
    "_http._tcp.local.",
    "_ipp._tcp.local.",
    "_printer._tcp.local.",
    "_raop._tcp.local.",
    "_smb._tcp.local.",
    "_spotify-connect._tcp.local.",
    "_ssh._tcp.local.",
    "_workstation._tcp.local.",
];

/// Service types whose instance name is the name a person gave the device.
const FRIENDLY: &[&str] = &[
    "_airplay._tcp",
    "_companion-link._tcp",
    "_googlecast._tcp",
    "_hap._tcp",
    "_ipp._tcp",
    "_ipps._tcp",
    "_printer._tcp",
    "_raop._tcp",
    "_sonos._tcp",
    "_spotify-connect._tcp",
];

/// Listens for `window`, sending what each host announces with all the addresses it gives.
pub async fn browse(window: Duration, found: mpsc::Sender<(Vec<IpAddr>, Mdns)>) {
    let daemon = match ServiceDaemon::new() {
        Ok(daemon) => Daemon(daemon),
        Err(error) => {
            tracing::info!(%error, "mDNS is not available");
            return;
        }
    };
    let (events, mut merged) = mpsc::channel(256);
    let mut browsed = HashSet::new();
    let browse_type = |kind: &str, browsed: &mut HashSet<String>| {
        if browsed.len() >= MAX_TYPES || !browsed.insert(kind.to_owned()) {
            return;
        }
        if let Ok(receiver) = daemon.browse(kind) {
            let events = events.clone();
            tokio::spawn(async move {
                while let Ok(event) = receiver.recv_async().await {
                    if events.send(event).await.is_err() {
                        break;
                    }
                }
            });
        }
    };
    browse_type(META_QUERY, &mut browsed);
    for kind in COMMON {
        browse_type(kind, &mut browsed);
    }
    let deadline = tokio::time::sleep(window);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            () = &mut deadline => break,
            event = merged.recv() => match event {
                Some(ServiceEvent::ServiceFound(kind, fullname)) if kind == META_QUERY => {
                    browse_type(&fullname, &mut browsed);
                }
                Some(ServiceEvent::ServiceResolved(service)) => {
                    let txt = |key: &str| service.get_property_val_str(key).map(str::to_owned);
                    let mdns = describe(&service.ty_domain, &service.fullname, &service.host, txt);
                    let addresses = service.get_addresses();
                    crate::scope::remember_all(addresses.iter().filter_map(|address| match address {
                        ScopedIp::V6(address) => Some((*address.addr(), address.scope_id().index)),
                        _ => None,
                    }));
                    let addresses = addresses.iter().map(ScopedIp::to_ip_addr).collect();
                    if found.send((addresses, mdns)).await.is_err() {
                        break;
                    }
                }
                Some(_) => {}
                None => break,
            },
        }
    }
}

/// Shuts the daemon's thread down however browsing ends, also when a scan is stopped early.
struct Daemon(ServiceDaemon);

impl std::ops::Deref for Daemon {
    type Target = ServiceDaemon;

    fn deref(&self) -> &ServiceDaemon {
        &self.0
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.shutdown();
    }
}

/// What one resolved service says about its host.
pub fn describe(
    kind: &str,
    fullname: &str,
    host: &str,
    txt: impl Fn(&str) -> Option<String>,
) -> Mdns {
    let kind = kind.trim_end_matches('.').trim_end_matches(".local");
    let name = host
        .trim_end_matches('.')
        .trim_end_matches(".local")
        .to_owned();
    let instance = FRIENDLY
        .contains(&kind)
        .then(|| {
            txt("fn").or_else(|| {
                let instance = instance_name_unescaped(fullname);
                // AirPlay audio names itself `MAC@Name`.
                let instance = instance
                    .split_once('@')
                    .map_or(instance.as_str(), |(_, name)| name);
                (!looks_generated(instance)).then(|| instance.to_owned())
            })
        })
        .flatten();
    let model = txt("md")
        .or_else(|| txt("model").filter(|_| kind == "_device-info._tcp"))
        .or_else(|| txt("ty"))
        .or_else(|| txt("usb_MDL"));
    Mdns {
        name: (!name.is_empty()).then_some(name),
        services: vec![kind.to_owned()],
        instance,
        model,
    }
}

/// Names like `Chromecast-5f1c…` or bare identifiers are not worth showing.
fn looks_generated(name: &str) -> bool {
    let hex = name.chars().filter(char::is_ascii_hexdigit).count();
    name.is_empty() || (name.len() >= 16 && hex * 4 >= name.len() * 3)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_txt(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn friendly_services_name_the_device() {
        let mdns = describe(
            "_raop._tcp.local.",
            "A4B1C2D3E4F5@Kitchen._raop._tcp.local.",
            "kitchen-speaker.local.",
            no_txt,
        );
        assert_eq!(mdns.name.as_deref(), Some("kitchen-speaker"));
        assert_eq!(mdns.services, ["_raop._tcp"]);
        assert_eq!(mdns.instance.as_deref(), Some("Kitchen"));
    }

    #[test]
    fn cast_devices_use_their_txt_name_and_model() {
        let txt = |key: &str| match key {
            "fn" => Some("Living Room TV".to_owned()),
            "md" => Some("Chromecast Ultra".to_owned()),
            _ => None,
        };
        let mdns = describe(
            "_googlecast._tcp.local.",
            "Chromecast-Ultra-5f1c2a9b8e7d6c5b4a39281706f5e4d3._googlecast._tcp.local.",
            "5f1c2a9b.local.",
            txt,
        );
        assert_eq!(mdns.instance.as_deref(), Some("Living Room TV"));
        assert_eq!(mdns.model.as_deref(), Some("Chromecast Ultra"));
    }

    #[test]
    fn other_services_only_name_the_host() {
        let txt = |key: &str| (key == "model").then(|| "MacBookPro18,1".to_owned());
        let mdns = describe(
            "_device-info._tcp.local.",
            "Sams-MacBook._device-info._tcp.local.",
            "Sams-MacBook.local.",
            txt,
        );
        assert_eq!(mdns.instance, None);
        assert_eq!(mdns.model.as_deref(), Some("MacBookPro18,1"));
        let ssh = describe(
            "_ssh._tcp.local.",
            "nas._ssh._tcp.local.",
            "nas.local.",
            txt,
        );
        assert_eq!(ssh.model, None);
    }

    #[test]
    fn generated_names_are_skipped() {
        assert!(looks_generated("5f1c2a9b8e7d6c5b4a39281706f5e4d3"));
        assert!(!looks_generated("Living Room"));
        assert!(!looks_generated("Brother HL-L2350DW"));
    }
}
