//! The Tailscale network this machine is on, as tailscaled tells any local user over its local
//! API. A tailnet is no subnet to sweep: this machine has a lone /32 in 100.64.0.0/10, so its
//! devices are the peers tailscaled knows, and the subnets they route are networks of their own.

use std::collections::HashMap;
use std::io::{self, Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use serde::Deserialize;

use crate::targets::{Target, Targets};

const SOCKET: &str = "/var/run/tailscale/tailscaled.sock";
const TIMEOUT: Duration = Duration::from_secs(1);
/// The most of a reply read; a tailnet of thousands of devices stays well below.
const MAX_REPLY: u64 = 32 << 20;
/// Routes wider than this are exit routes to the internet rather than a network behind a peer.
const WIDEST_ROUTE: u8 = 8;

/// The tailnet: this machine's address on it, the devices it can reach there and the subnets
/// those devices route for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tailnet {
    pub address: Option<Ipv4Addr>,
    /// By address.
    pub peers: Vec<Peer>,
    /// The subnets peers route, when this machine accepts them.
    pub routes: Vec<Route>,
}

/// Another device on the tailnet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub address: Ipv4Addr,
    /// Its `MagicDNS` name, or the host name it reports.
    pub name: String,
}

/// A subnet a peer routes into the tailnet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub network: Ipv4Addr,
    pub prefix: u8,
    /// The name of the peer that routes it.
    pub via: String,
}

impl Tailnet {
    /// The tailnet as tailscaled tells it; `None` when Tailscale is not installed, not running
    /// or not logged in.
    pub fn read() -> Option<Self> {
        let status = match get("/localapi/v0/status").and_then(|body| parse_status(&body)) {
            Ok(status) => status,
            Err(error) => {
                tracing::debug!(%error, "cannot ask tailscaled for the tailnet");
                return None;
            }
        };
        let accepts_routes = get("/localapi/v0/prefs")
            .and_then(|body| Ok(serde_json::from_slice::<Prefs>(&body)?.route_all))
            .inspect_err(|error| tracing::debug!(%error, "cannot ask tailscaled for its prefs"))
            .unwrap_or(false);
        Some(Self::from_status(status, accepts_routes))
    }

    fn from_status(status: Status, accepts_routes: bool) -> Self {
        let mut peers = Vec::new();
        let mut routes = Vec::new();
        // Mullvad's exit nodes come with a location and are no devices of the tailnet.
        for peer in status
            .peers
            .into_values()
            .filter(|peer| peer.location.is_none())
        {
            let Some(address) = ipv4(&peer.addresses) else {
                continue;
            };
            let name = peer.name();
            if accepts_routes {
                routes.extend(
                    peer.routes
                        .iter()
                        .filter_map(|route| parse_route(route))
                        .map(|(network, prefix)| Route {
                            network,
                            prefix,
                            via: name.clone(),
                        }),
                );
            }
            peers.push(Peer { address, name });
        }
        peers.sort_by_key(|peer| peer.address);
        routes.sort_by_key(|route| (route.network, route.prefix));
        routes.dedup_by_key(|route| (route.network, route.prefix));
        Self {
            address: status.own.as_ref().and_then(|own| ipv4(&own.addresses)),
            peers,
            routes,
        }
    }

    /// Every peer, to scan; `None` without any.
    pub fn targets(&self) -> Option<Targets> {
        (!self.peers.is_empty()).then(|| {
            Targets(
                self.peers
                    .iter()
                    .map(|peer| Target::Range {
                        start: peer.address.into(),
                        end: peer.address.into(),
                    })
                    .collect(),
            )
        })
    }

    /// The peers' names by address.
    pub fn names(&self) -> HashMap<IpAddr, String> {
        self.peers
            .iter()
            .map(|peer| (IpAddr::V4(peer.address), peer.name.clone()))
            .collect()
    }
}

impl Route {
    pub fn target(&self) -> Target {
        Target::Cidr {
            network: self.network.into(),
            prefix: self.prefix,
        }
    }

    pub fn targets(&self) -> Targets {
        Targets(vec![self.target()])
    }
}

/// Whether `targets` reach into the range Tailscale gives its devices addresses from.
pub fn reaches_tailnet(targets: &Targets) -> bool {
    targets.overlaps(Ipv4Addr::new(100, 64, 0, 0).into(), 10)
}

/// Asks tailscaled's local API for `path` and gives the reply's body.
fn get(path: &str) -> io::Result<Vec<u8>> {
    let mut stream = UnixStream::connect(SOCKET)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    // HTTP/1.0, so tailscaled closes the connection after its reply, with no chunks in it.
    write!(
        stream,
        "GET {path} HTTP/1.0\r\nHost: local-tailscaled.sock\r\n\r\n"
    )?;
    let mut reply = Vec::new();
    stream.take(MAX_REPLY).read_to_end(&mut reply)?;
    body(reply)
}

/// The body of an HTTP reply that says 200.
fn body(mut reply: Vec<u8>) -> io::Result<Vec<u8>> {
    let invalid = |what: &str| io::Error::new(io::ErrorKind::InvalidData, what.to_owned());
    let end = reply
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| invalid("no end of the headers"))?;
    let status = reply
        .split(|byte| *byte == b'\r')
        .next()
        .and_then(|line| std::str::from_utf8(line).ok())
        .ok_or_else(|| invalid("no status line"))?;
    if status.split(' ').nth(1) != Some("200") {
        return Err(io::Error::other(format!("tailscaled says {status}")));
    }
    Ok(reply.split_off(end + 4))
}

#[derive(Debug, Deserialize)]
struct Status {
    #[serde(rename = "BackendState")]
    state: String,
    #[serde(rename = "Self")]
    own: Option<PeerStatus>,
    #[serde(rename = "Peer", default, deserialize_with = "nullable")]
    peers: HashMap<String, PeerStatus>,
}

#[derive(Debug, Deserialize)]
struct PeerStatus {
    #[serde(rename = "TailscaleIPs", default, deserialize_with = "nullable")]
    addresses: Vec<String>,
    #[serde(rename = "HostName", default)]
    host_name: String,
    #[serde(rename = "DNSName", default)]
    dns_name: String,
    #[serde(rename = "PrimaryRoutes", default, deserialize_with = "nullable")]
    routes: Vec<String>,
    #[serde(rename = "Location")]
    location: Option<serde_json::Value>,
}

impl PeerStatus {
    fn name(&self) -> String {
        let dns = self.dns_name.trim_end_matches('.');
        if dns.is_empty() {
            self.host_name.clone()
        } else {
            dns.to_owned()
        }
    }
}

/// Go writes an empty list or map as `null`.
fn nullable<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Option::unwrap_or_default)
}

#[derive(Debug, Deserialize)]
struct Prefs {
    #[serde(rename = "RouteAll", default)]
    route_all: bool,
}

/// The status, when tailscaled is up and logged in.
fn parse_status(body: &[u8]) -> io::Result<Status> {
    let status: Status = serde_json::from_slice(body)?;
    if status.state != "Running" {
        return Err(io::Error::other(format!("tailscaled is {}", status.state)));
    }
    Ok(status)
}

fn ipv4(addresses: &[String]) -> Option<Ipv4Addr> {
    addresses.iter().find_map(|address| address.parse().ok())
}

/// An IPv4 subnet narrow enough to scan as a network.
fn parse_route(text: &str) -> Option<(Ipv4Addr, u8)> {
    let (network, prefix) = text.split_once('/')?;
    let network: Ipv4Addr = network.parse().ok()?;
    let prefix: u8 = prefix.parse().ok()?;
    (WIDEST_ROUTE..=32)
        .contains(&prefix)
        .then_some((network, prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str = r#"{
        "BackendState": "Running",
        "Self": {"TailscaleIPs": ["100.90.7.44", "fd7a:115c:a1e0::1"], "HostName": "laptop",
                 "DNSName": "laptop.tail1234.ts.net."},
        "Peer": {
            "nodekey:a": {"TailscaleIPs": ["100.72.0.9", "fd7a:115c:a1e0::9"], "HostName": "NAS",
                          "DNSName": "nas.tail1234.ts.net.",
                          "PrimaryRoutes": ["192.168.0.0/24", "0.0.0.0/0", "2001:db8::/64"]},
            "nodekey:b": {"TailscaleIPs": ["100.64.0.3"], "HostName": "phone", "DNSName": "",
                          "PrimaryRoutes": null},
            "nodekey:c": {"TailscaleIPs": ["100.80.0.1"], "HostName": "se-sto-wg-001",
                          "DNSName": "se-sto-wg-001.mullvad.ts.net.",
                          "Location": {"Country": "Sweden"}},
            "nodekey:d": {"TailscaleIPs": ["fd7a:115c:a1e0::4"], "HostName": "v6-only"}
        }
    }"#;

    fn tailnet(accepts_routes: bool) -> Tailnet {
        Tailnet::from_status(parse_status(STATUS.as_bytes()).unwrap(), accepts_routes)
    }

    #[test]
    fn the_peers_are_the_devices_of_the_tailnet() {
        let tailnet = tailnet(true);
        assert_eq!(tailnet.address, Some(Ipv4Addr::new(100, 90, 7, 44)));
        assert_eq!(
            tailnet.peers,
            [
                Peer {
                    address: Ipv4Addr::new(100, 64, 0, 3),
                    name: "phone".to_owned(),
                },
                Peer {
                    address: Ipv4Addr::new(100, 72, 0, 9),
                    name: "nas.tail1234.ts.net".to_owned(),
                },
            ]
        );
        assert_eq!(
            tailnet.targets().unwrap().to_string(),
            "100.64.0.3, 100.72.0.9"
        );
        assert_eq!(
            tailnet.names()[&IpAddr::V4(Ipv4Addr::new(100, 72, 0, 9))],
            "nas.tail1234.ts.net"
        );
    }

    #[test]
    fn only_accepted_subnet_routes_count() {
        assert_eq!(
            tailnet(true).routes,
            [Route {
                network: Ipv4Addr::new(192, 168, 0, 0),
                prefix: 24,
                via: "nas.tail1234.ts.net".to_owned(),
            }]
        );
        assert_eq!(
            tailnet(true).routes[0].target().to_string(),
            "192.168.0.0/24"
        );
        assert!(tailnet(false).routes.is_empty());
    }

    #[test]
    fn a_tailnet_that_is_not_running_is_none() {
        let stopped = r#"{"BackendState": "Stopped", "Self": null, "Peer": null}"#;
        assert!(parse_status(stopped.as_bytes()).is_err());
    }

    #[test]
    fn a_tailnet_without_peers_has_no_targets() {
        let alone = r#"{"BackendState": "Running", "Self": null}"#;
        let tailnet = Tailnet::from_status(parse_status(alone.as_bytes()).unwrap(), true);
        assert!(tailnet.targets().is_none());
    }

    #[test]
    fn the_body_follows_a_200() {
        let reply = b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{}".to_vec();
        assert_eq!(body(reply).unwrap(), b"{}");
        let refused = b"HTTP/1.0 403 Forbidden\r\n\r\nnope".to_vec();
        assert!(body(refused).is_err());
        assert!(body(b"HTTP/1.0 200 OK\r\n".to_vec()).is_err());
    }

    #[test]
    fn tailnet_addresses_are_recognised() {
        let reaches = |text| reaches_tailnet(&Targets::parse(text).unwrap());
        assert!(reaches("100.72.0.9"));
        assert!(reaches("100.64.0.0/10"));
        assert!(!reaches("100.128.0.1"));
        assert!(!reaches("192.168.0.0/24"));
    }

    #[test]
    fn reading_the_tailnet_does_not_fail() {
        let _ = Tailnet::read();
    }
}
