//! The DNS servers this machine asks: each interface's own as systemd-resolved keeps them, or
//! else the ones `resolv.conf` names for the machine as a whole.

use std::collections::HashMap;
use std::io::{self, BufRead as _, BufReader, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use serde::Deserialize;

const RESOLVED: &str = "/run/systemd/resolve/io.systemd.Resolve";
const RESOLV_CONF: &str = "/etc/resolv.conf";
/// The servers systemd-resolved sends its stub's questions on to, when it has no varlink dump.
const RESOLVED_UPLINKS: &str = "/run/systemd/resolve/resolv.conf";
const TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DnsServers {
    by_interface: HashMap<u32, Vec<IpAddr>>,
    global: Vec<IpAddr>,
}

impl DnsServers {
    pub(crate) fn read() -> Self {
        match from_resolved() {
            Ok(servers) => servers,
            Err(error) => {
                tracing::debug!(%error, "cannot ask systemd-resolved for the DNS servers");
                Self {
                    by_interface: HashMap::new(),
                    global: from_resolv_conf(),
                }
            }
        }
    }

    /// The servers of `interface`, or for the default one the machine's when it has none.
    pub(crate) fn of(&self, interface: u32, is_default: bool) -> Vec<IpAddr> {
        match self.by_interface.get(&interface) {
            Some(servers) if !servers.is_empty() => servers.clone(),
            _ if is_default => self.global.clone(),
            _ => Vec::new(),
        }
    }
}

fn from_resolved() -> io::Result<DnsServers> {
    let mut stream = UnixStream::connect(RESOLVED)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    stream.write_all(b"{\"method\":\"io.systemd.Resolve.DumpDNSConfiguration\"}\0")?;
    let mut reply = Vec::new();
    BufReader::new(stream).read_until(0, &mut reply)?;
    reply.pop_if(|byte| *byte == 0);
    parse_dump(&reply)
}

#[derive(Deserialize)]
struct Reply {
    error: Option<String>,
    parameters: Option<Dump>,
}

#[derive(Deserialize)]
struct Dump {
    configuration: Vec<Configuration>,
}

#[derive(Deserialize)]
struct Configuration {
    ifindex: Option<u32>,
    delegate: Option<String>,
    servers: Option<Vec<Server>>,
}

#[derive(Deserialize)]
struct Server {
    address: Vec<u8>,
}

impl Server {
    fn ip(&self) -> Option<IpAddr> {
        match self.address.len() {
            4 => <[u8; 4]>::try_from(self.address.as_slice())
                .ok()
                .map(|octets| Ipv4Addr::from(octets).into()),
            16 => <[u8; 16]>::try_from(self.address.as_slice())
                .ok()
                .map(|octets| Ipv6Addr::from(octets).into()),
            _ => None,
        }
    }
}

fn parse_dump(reply: &[u8]) -> io::Result<DnsServers> {
    let reply: Reply = serde_json::from_slice(reply)?;
    if let Some(error) = reply.error {
        return Err(io::Error::other(error));
    }
    let dump = reply
        .parameters
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no parameters"))?;
    let mut servers = DnsServers::default();
    for configuration in dump.configuration {
        if configuration.delegate.is_some() {
            continue;
        }
        let addresses: Vec<IpAddr> = configuration
            .servers
            .unwrap_or_default()
            .iter()
            .filter_map(Server::ip)
            .collect();
        match configuration.ifindex {
            Some(index) => {
                servers.by_interface.insert(index, addresses);
            }
            None => servers.global = addresses,
        }
    }
    Ok(servers)
}

fn from_resolv_conf() -> Vec<IpAddr> {
    let named = read_nameservers(Path::new(RESOLV_CONF));
    if named.iter().any(|server| !is_resolved_stub(*server)) {
        return named
            .into_iter()
            .filter(|server| !is_resolved_stub(*server))
            .collect();
    }
    read_nameservers(Path::new(RESOLVED_UPLINKS))
}

/// The addresses systemd-resolved answers on itself, which stand for the real servers.
fn is_resolved_stub(server: IpAddr) -> bool {
    [Ipv4Addr::new(127, 0, 0, 53), Ipv4Addr::new(127, 0, 0, 54)]
        .map(IpAddr::V4)
        .contains(&server)
}

fn read_nameservers(path: &Path) -> Vec<IpAddr> {
    std::fs::read_to_string(path)
        .map(|text| nameservers(&text))
        .unwrap_or_default()
}

fn nameservers(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            (fields.next()? == "nameserver").then_some(())?;
            let server = fields.next()?;
            let address = server
                .split_once('%')
                .map_or(server, |(address, _)| address);
            address.parse().ok()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn resolved_gives_each_interface_its_servers() {
        let reply = br#"{"parameters":{"configuration":[
            {"dnssec":"no","servers":[{"address":[9,9,9,9],"family":2,"port":53}]},
            {"ifname":"wlp3s0","ifindex":3,"servers":[
                {"addressString":"192.168.0.2","address":[192,168,0,2],"family":2,"port":53},
                {"address":[32,1,13,184,0,0,0,0,0,0,0,0,0,0,0,83],"family":10,"port":53}
            ]},
            {"ifname":"docker0","ifindex":13,"defaultRoute":false},
            {"delegate":"corp","servers":[{"address":[10,0,0,53],"family":2,"port":53}]}
        ]}}"#;
        let servers = parse_dump(reply).unwrap();
        assert_eq!(
            servers.of(3, false),
            [ip("192.168.0.2"), ip("2001:db8::53")]
        );
        assert!(servers.of(13, false).is_empty());
        assert_eq!(servers.of(13, true), [ip("9.9.9.9")]);
        assert_eq!(servers.of(42, true), [ip("9.9.9.9")]);
        assert_eq!(servers.global, [ip("9.9.9.9")]);
    }

    #[test]
    fn an_error_from_resolved_is_an_error() {
        let reply = br#"{"error":"org.varlink.service.MethodNotFound","parameters":{}}"#;
        assert!(parse_dump(reply).is_err());
    }

    #[test]
    fn resolv_conf_names_its_servers() {
        let text = "# nameserver 192.0.2.1\nsearch home\nnameserver 192.168.0.2\n\
                    nameserver fe80::1%wlp3s0\nnameserver localhost\noptions edns0";
        assert_eq!(nameservers(text), [ip("192.168.0.2"), ip("fe80::1")]);
    }

    #[test]
    fn the_stub_of_systemd_resolved_is_not_a_server() {
        assert!(is_resolved_stub(ip("127.0.0.53")));
        assert!(!is_resolved_stub(ip("127.0.0.1")));
        assert!(!is_resolved_stub(ip("192.168.0.2")));
    }

    #[test]
    fn the_servers_can_be_read() {
        let _ = DnsServers::read();
    }
}
