//! Asking the network who is there and what they are called, beyond pings.

pub mod mdns;
pub mod netbios;
pub mod ssdp;

use std::net::Ipv4Addr;
use std::time::Duration;

use tokio::sync::mpsc;

use crate::host::HostPatch;
use crate::targets::Targets;

/// Listens for multicast announcements for `window`, sending patches for the hosts in
/// `targets`.
pub async fn listen(
    window: Duration,
    targets: Targets,
    patches: mpsc::Sender<(Ipv4Addr, HostPatch)>,
) {
    let (mdns_found, mut mdns) = mpsc::channel(64);
    let (ssdp_found, mut ssdp) = mpsc::channel(64);
    let forward = async {
        let mut mdns_open = true;
        let mut ssdp_open = true;
        while mdns_open || ssdp_open {
            let found = tokio::select! {
                found = mdns.recv(), if mdns_open => {
                    mdns_open = found.is_some();
                    found.map(|(ip, found)| (ip, HostPatch::Mdns(found)))
                }
                found = ssdp.recv(), if ssdp_open => {
                    ssdp_open = found.is_some();
                    found.map(|(ip, found)| (ip, HostPatch::Upnp(found)))
                }
            };
            let Some((ip, patch)) = found else { continue };
            if targets.contains(ip) && patches.send((ip, patch)).await.is_err() {
                break;
            }
        }
    };
    tokio::join!(
        mdns::browse(window, mdns_found),
        ssdp::discover(window, ssdp_found),
        forward
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn listening_ends_with_its_window() {
        let (patches, mut received) = mpsc::channel(64);
        let targets = Targets::parse("192.0.2.0/24").unwrap();
        tokio::time::timeout(
            Duration::from_secs(10),
            listen(Duration::from_millis(300), targets, patches),
        )
        .await
        .unwrap();
        // TEST-NET-1 hosts never announce themselves.
        assert!(received.try_recv().is_err());
    }
}
