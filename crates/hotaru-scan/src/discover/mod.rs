//! Asking the network who is there and what they are called, beyond pings.

pub mod ipv6;
pub mod mdns;
pub mod netbios;
pub mod ssdp;

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use tokio::sync::mpsc;

use crate::host::HostPatch;

/// What one device said about itself, and the addresses it said it from.
#[derive(Debug, Clone, PartialEq)]
pub struct Announcement {
    pub addresses: Vec<IpAddr>,
    pub patch: HostPatch,
}

/// Listens for multicast announcements for `window`, sending each one on. SSDP searches go out
/// from each of `ssdp_from`, this machine's addresses on the networks scanned.
pub async fn listen(
    window: Duration,
    ssdp_from: Vec<Ipv4Addr>,
    announcements: mpsc::Sender<Announcement>,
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
                    found.map(|(addresses, found)| Announcement { addresses, patch: HostPatch::Mdns(found) })
                }
                found = ssdp.recv(), if ssdp_open => {
                    ssdp_open = found.is_some();
                    found.map(|(ip, found)| Announcement {
                        addresses: vec![IpAddr::V4(ip)],
                        patch: HostPatch::Upnp(found),
                    })
                }
            };
            let Some(announcement) = found else { continue };
            if announcements.send(announcement).await.is_err() {
                break;
            }
        }
    };
    tokio::join!(
        mdns::browse(window, mdns_found),
        ssdp::discover(window, ssdp_from, ssdp_found),
        forward
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn listening_ends_with_its_window() {
        let (patches, mut received) = mpsc::channel(64);
        let drain = tokio::spawn(async move { while received.recv().await.is_some() {} });
        tokio::time::timeout(
            Duration::from_secs(10),
            listen(
                Duration::from_millis(300),
                vec![Ipv4Addr::LOCALHOST],
                patches,
            ),
        )
        .await
        .unwrap();
        drain.await.unwrap();
    }
}
