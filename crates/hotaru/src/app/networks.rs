//! This machine's networks as the sidebar lists them, kept up to date as the machine joins and
//! leaves networks, and the rule for when the target line follows along.

use std::time::Duration;

use hotaru_scan::interfaces::{self, Changes, Network};
use iced::futures::{SinkExt as _, Stream};
use tokio::sync::mpsc;

/// How long the kernel's announcements may keep coming before the networks are read again.
/// Joining a network is a burst of them: the link comes up, the lease arrives, routes follow.
const SETTLE: Duration = Duration::from_millis(500);

/// The networks to list now, leaving out the bridges of containers and virtual machines.
pub fn current() -> Vec<Network> {
    interfaces::networks()
        .into_iter()
        .filter(|network| !is_virtual(&network.interface))
        .collect()
}

/// The networks each time the kernel announces a change, while the stream is polled. They may
/// be the same as before: a route can change without changing a network.
pub fn changes() -> impl Stream<Item = Vec<Network>> {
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
    fn container_bridges_are_left_out() {
        assert!(is_virtual("docker0"));
        assert!(is_virtual("br-1a2b3c"));
        assert!(!is_virtual("wlp3s0"));
        assert!(!is_virtual("enp0s31f6"));
    }
}
