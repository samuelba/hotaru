//! This machine's networks as the sidebar lists them, kept up to date as the machine joins and
//! leaves networks, and the rule for when the target line follows along.

use std::net::IpAddr;
use std::time::Duration;

use hotaru_scan::interfaces::{self, Changes, Network};
use hotaru_scan::tailscale::{Route, Tailnet};
use iced::futures::{SinkExt as _, Stream};
use tokio::sync::mpsc;

/// How long the kernel's announcements may keep coming before the networks are read again.
/// Joining a network is a burst of them: the link comes up, the lease arrives, routes follow.
const SETTLE: Duration = Duration::from_millis(500);

/// What the sidebar lists under Networks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Networks {
    /// This machine's own networks, the default one first.
    pub local: Vec<Network>,
    pub tailnet: Option<Tailnet>,
}

impl Networks {
    /// The subnets the tailnet routes, leaving out those this machine is on itself.
    pub fn routes(&self) -> impl Iterator<Item = &Route> {
        self.tailnet
            .iter()
            .flat_map(|tailnet| &tailnet.routes)
            .filter(|route| {
                let targets = route.targets();
                !self
                    .local
                    .iter()
                    .any(|network| network.covered_by(&targets))
            })
    }
}

/// The networks to list now, leaving out the bridges of containers and virtual machines.
pub fn current() -> Networks {
    Networks {
        local: interfaces::networks()
            .into_iter()
            .filter(|network| !is_virtual(&network.interface))
            .collect(),
        tailnet: Tailnet::read(),
    }
}

/// The networks each time the kernel announces a change, while the stream is polled. They may
/// be the same as before: a route can change without changing a network. Tailscale's routes to
/// its peers change with the tailnet, so its devices coming and going are heard too.
pub fn changes() -> impl Stream<Item = Networks> {
    iced::stream::channel(1, async |mut output| {
        let changes = match Changes::new() {
            Ok(changes) => changes,
            Err(error) => {
                tracing::debug!(%error, "cannot watch the networks");
                return;
            }
        };
        let (sender, mut heard) = mpsc::channel(1);
        let watcher = std::thread::Builder::new()
            .name("networks".to_owned())
            .spawn(move || listen(&changes, &sender));
        if let Err(error) = watcher {
            tracing::debug!(%error, "cannot watch the networks");
            return;
        }
        while heard.recv().await.is_some() {
            tokio::time::sleep(SETTLE).await;
            while heard.try_recv().is_ok() {}
            let Ok(networks) = tokio::task::spawn_blocking(current).await else {
                break;
            };
            if output.send(networks).await.is_err() {
                break;
            }
        }
    })
}

/// Passes on each change the kernel announces, until it cannot be heard or no one listens.
fn listen(changes: &Changes, sender: &mpsc::Sender<()>) {
    loop {
        if let Err(error) = changes.wait() {
            tracing::debug!(%error, "stopped watching the networks");
            return;
        }
        if let Err(mpsc::error::TrySendError::Closed(())) = sender.try_send(()) {
            return;
        }
    }
}

/// Whether `targets` are one of the `networks`, as the sidebar offers it.
pub fn is_network(targets: &str, networks: &[Network]) -> bool {
    let targets = targets.trim();
    networks
        .iter()
        .any(|network| network.target().to_string() == targets)
}

/// The targets to switch to now that the machine is on `networks`: the default network, when the
/// targets were a network the machine left. Targets the user chose otherwise stay, and so do
/// these while no network is up, to be followed once one is.
pub fn follow(targets: &str, following: bool, networks: &[Network]) -> Option<String> {
    let default = networks.first()?;
    (following && !is_network(targets, networks)).then(|| default.target().to_string())
}

/// The targets to start with, and whether they follow the network: the last ones scanned, unless
/// they were a network the machine is no longer on.
pub fn initial(last: Option<&str>, last_was_network: bool, networks: &[Network]) -> (String, bool) {
    let (targets, following) = match last {
        Some(last) => (last.to_owned(), last_was_network),
        None => (String::new(), true),
    };
    let targets = follow(&targets, following, networks).unwrap_or(targets);
    (targets, following)
}

/// The lines the sidebar shows under the tailnet: how many devices it has and this machine's
/// address on it.
pub fn tailnet_details(tailnet: &Tailnet) -> Vec<String> {
    let devices = match tailnet.peers.len() {
        1 => "1 device".to_owned(),
        count => format!("{count} devices"),
    };
    let mut details = vec![devices];
    if let Some(address) = tailnet.address {
        details.push(format!("This machine {address}"));
    }
    details
}

/// The lines the sidebar shows under a network's name: its subnet, then its gateway and its DNS
/// servers, on one line when the router is both.
pub fn details(network: &Network) -> Vec<String> {
    let mut details = vec![network.target().to_string()];
    let dns = network
        .dns
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    match network.gateway {
        Some(gateway) if network.dns == [IpAddr::V4(gateway)] => {
            details.push(format!("Gateway and DNS {gateway}"));
            return details;
        }
        Some(gateway) => details.push(format!("Gateway {gateway}")),
        None => {}
    }
    if !dns.is_empty() {
        details.push(format!("DNS {dns}"));
    }
    details
}

/// Bridges for containers and virtual machines, which only clutter the sidebar.
fn is_virtual(interface: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "br-", "docker", "veth", "virbr", "podman", "cni", "flannel", "lxc", "lxd", "vnet", "kube",
    ];
    PREFIXES.iter().any(|prefix| interface.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(interface: &str, address: &str) -> Network {
        Network {
            interface: interface.to_owned(),
            address: address.parse().unwrap(),
            prefix: 24,
            mac: None,
            gateway: None,
            dns: Vec::new(),
            wireless: false,
        }
    }

    #[test]
    fn a_followed_network_that_is_gone_gives_way_to_the_default_one() {
        let now = [network("wlan0", "10.0.0.5"), network("eth0", "192.168.1.5")];
        assert_eq!(
            follow("172.16.0.0/24", true, &now).as_deref(),
            Some("10.0.0.0/24")
        );
    }

    #[test]
    fn a_followed_network_that_is_still_there_stays() {
        let now = [network("wlan0", "10.0.0.5"), network("eth0", "192.168.1.5")];
        assert_eq!(follow(" 192.168.1.0/24 ", true, &now), None);
    }

    #[test]
    fn targets_the_user_chose_stay() {
        let now = [network("wlan0", "10.0.0.5")];
        assert_eq!(follow("192.168.1.10-20", false, &now), None);
    }

    #[test]
    fn without_a_network_nothing_changes() {
        assert_eq!(follow("192.168.1.0/24", true, &[]), None);
    }

    #[test]
    fn empty_targets_follow_the_first_network_to_come_up() {
        let now = [network("eth0", "192.168.1.5")];
        assert_eq!(follow("", true, &now).as_deref(), Some("192.168.1.0/24"));
    }

    #[test]
    fn the_last_targets_are_offered_again_unless_their_network_is_gone() {
        let now = [network("wlan0", "10.0.0.5")];
        assert_eq!(
            initial(Some("192.168.1.0/24"), true, &now),
            ("10.0.0.0/24".to_owned(), true)
        );
        assert_eq!(
            initial(Some("10.0.0.0/24"), true, &now),
            ("10.0.0.0/24".to_owned(), true)
        );
        assert_eq!(
            initial(Some("192.168.1.0/24"), false, &now),
            ("192.168.1.0/24".to_owned(), false)
        );
        assert_eq!(initial(None, false, &now), ("10.0.0.0/24".to_owned(), true));
        assert_eq!(initial(None, false, &[]), (String::new(), true));
    }

    #[test]
    fn a_network_shows_its_gateway_and_dns_servers() {
        let mut network = network("wlan0", "192.168.1.5");
        assert_eq!(details(&network), ["192.168.1.0/24"]);

        network.gateway = Some("192.168.1.1".parse().unwrap());
        assert_eq!(details(&network), ["192.168.1.0/24", "Gateway 192.168.1.1"]);

        network.dns = vec!["192.168.1.1".parse().unwrap()];
        assert_eq!(
            details(&network),
            ["192.168.1.0/24", "Gateway and DNS 192.168.1.1"]
        );

        network.dns = vec![
            "192.168.1.2".parse().unwrap(),
            "2001:db8::53".parse().unwrap(),
        ];
        assert_eq!(
            details(&network),
            [
                "192.168.1.0/24",
                "Gateway 192.168.1.1",
                "DNS 192.168.1.2, 2001:db8::53"
            ]
        );

        network.gateway = None;
        assert_eq!(
            details(&network),
            ["192.168.1.0/24", "DNS 192.168.1.2, 2001:db8::53"]
        );
    }

    fn route(network: &str, prefix: u8) -> Route {
        Route {
            network: network.parse().unwrap(),
            prefix,
            via: "nas".to_owned(),
        }
    }

    #[test]
    fn subnets_routed_over_the_tailnet_are_listed_away_from_them() {
        let networks = Networks {
            local: vec![network("wlan0", "192.168.1.5")],
            tailnet: Some(Tailnet {
                address: Some("100.90.7.44".parse().unwrap()),
                peers: Vec::new(),
                routes: vec![route("192.168.0.0", 24), route("192.168.1.0", 24)],
            }),
        };
        let routes: Vec<String> = networks
            .routes()
            .map(|route| route.target().to_string())
            .collect();
        assert_eq!(routes, ["192.168.0.0/24"]);
        assert_eq!(
            tailnet_details(networks.tailnet.as_ref().unwrap()),
            ["0 devices", "This machine 100.90.7.44"]
        );
    }

    #[test]
    fn container_bridges_are_left_out() {
        assert!(is_virtual("docker0"));
        assert!(is_virtual("br-1a2b3c"));
        assert!(!is_virtual("wlp3s0"));
        assert!(!is_virtual("enp0s31f6"));
    }
}
