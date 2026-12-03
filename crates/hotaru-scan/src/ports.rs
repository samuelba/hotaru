//! Which TCP ports to try, and trying them.

use std::fmt;
use std::io::ErrorKind;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

/// A ready-made list of ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum Preset {
    /// No port scan: only find who is there.
    None,
    Quick,
    #[default]
    Common,
    Web,
    Remote,
    MediaIot,
    WellKnown,
}

impl Preset {
    pub const ALL: [Preset; 7] = [
        Preset::None,
        Preset::Quick,
        Preset::Common,
        Preset::Web,
        Preset::Remote,
        Preset::MediaIot,
        Preset::WellKnown,
    ];

    pub fn ports(self) -> PortSet {
        match self {
            Preset::None => PortSet::default(),
            Preset::Quick => PortSet::from(&[22, 80, 443, 445, 3389, 8080][..]),
            Preset::Common => PortSet::from(
                &[
                    21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 548, 554, 631, 993, 995, 1883,
                    3000, 3306, 3389, 5000, 5432, 5900, 8006, 8008, 8080, 8123, 8443, 9100, 32400,
                ][..],
            ),
            Preset::Web => PortSet::from(
                &[
                    80, 81, 443, 3000, 5000, 5001, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090,
                    9443,
                ][..],
            ),
            Preset::Remote => PortSet::from(&[22, 23, 3389, 5800, 5900, 5901, 5985, 5986][..]),
            Preset::MediaIot => PortSet::from(
                &[
                    80, 443, 554, 1400, 1883, 5000, 5001, 7000, 8008, 8009, 8080, 8123, 8883, 9100,
                    32400,
                ][..],
            ),
            Preset::WellKnown => PortSet((1..=1024).collect()),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Preset::None => "No port scan",
            Preset::Quick => "Quick check",
            Preset::Common => "Common services",
            Preset::Web => "Web servers",
            Preset::Remote => "Remote access",
            Preset::MediaIot => "Media & smart home",
            Preset::WellKnown => "Ports 1–1024",
        }
    }

    /// What the preset looks for, in a sentence.
    pub fn description(self) -> &'static str {
        match self {
            Preset::None => "Only finds who is there, without trying any ports.",
            Preset::Quick => "SSH, web pages, Windows file sharing and remote desktop.",
            Preset::Common => {
                "File sharing, remote access, web, mail, DNS, databases, printers, media \
                 servers and smart home hubs."
            }
            Preset::Web => {
                "HTTP and HTTPS, on the ports web interfaces of routers, NAS boxes and \
                 development servers use."
            }
            Preset::Remote => {
                "SSH, Telnet, remote desktop (RDP), VNC and Windows remote management."
            }
            Preset::MediaIot => {
                "Chromecast, AirPlay, Sonos, cameras (RTSP), printers, MQTT, Home Assistant \
                 and Plex."
            }
            Preset::WellKnown => "Every well-known port. Slow on large ranges.",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Preset::None => "none",
            Preset::Quick => "quick",
            Preset::Common => "common",
            Preset::Web => "web",
            Preset::Remote => "remote",
            Preset::MediaIot => "media",
            Preset::WellKnown => "well-known",
        }
    }
}

impl fmt::Display for Preset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// A sorted set of ports without duplicates.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PortSet(Vec<u16>);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PortError {
    #[error("“{0}” is not a port or a range like 8000-8100")]
    Invalid(String),
    #[error("ports run from 1 to 65535, not “{0}”")]
    OutOfRange(String),
}

impl PortSet {
    /// A preset's key (`common`, `web`, …) or a list such as `22,80,8000-8100`.
    pub fn parse(spec: &str) -> Result<Self, PortError> {
        if let Some(preset) = Preset::ALL
            .iter()
            .find(|preset| preset.key() == spec.trim())
        {
            return Ok(preset.ports());
        }
        spec.parse()
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = u16> + '_ {
        self.0.iter().copied()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn contains(&self, port: u16) -> bool {
        self.0.binary_search(&port).is_ok()
    }

    /// The preset that lists exactly these ports.
    pub fn preset(&self) -> Option<Preset> {
        Preset::ALL
            .into_iter()
            .find(|preset| &preset.ports() == self)
    }
}

impl From<&[u16]> for PortSet {
    fn from(ports: &[u16]) -> Self {
        let mut ports = ports.to_vec();
        ports.sort_unstable();
        ports.dedup();
        ports.retain(|&port| port != 0);
        PortSet(ports)
    }
}

impl FromStr for PortSet {
    type Err = PortError;

    fn from_str(spec: &str) -> Result<Self, Self::Err> {
        let mut ports = Vec::new();
        for piece in spec
            .split([',', ' ', ';'])
            .map(str::trim)
            .filter(|piece| !piece.is_empty())
        {
            let number = |text: &str| -> Result<u16, PortError> {
                let value: u32 = text
                    .trim()
                    .parse()
                    .map_err(|_| PortError::Invalid(piece.to_owned()))?;
                u16::try_from(value)
                    .ok()
                    .filter(|&port| port != 0)
                    .ok_or_else(|| PortError::OutOfRange(piece.to_owned()))
            };
            match piece.split_once('-') {
                Some((start, end)) => {
                    let (start, end) = (number(start)?, number(end)?);
                    if end < start {
                        return Err(PortError::Invalid(piece.to_owned()));
                    }
                    ports.extend(start..=end);
                }
                None => ports.push(number(piece)?),
            }
        }
        Ok(PortSet::from(&ports[..]))
    }
}

/// The compact spelling, with runs as ranges: `22,80,8000-8100`.
impl fmt::Display for PortSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut index = 0;
        while index < self.0.len() {
            let start = self.0[index];
            let mut end = start;
            while index + 1 < self.0.len() && self.0[index + 1] == end + 1 {
                index += 1;
                end += 1;
            }
            if start != self.0[0] {
                f.write_str(",")?;
            }
            if end - start >= 2 {
                write!(f, "{start}-{end}")?;
            } else if end > start {
                write!(f, "{start},{end}")?;
            } else {
                write!(f, "{start}")?;
            }
            index += 1;
        }
        Ok(())
    }
}

/// The usual service on a port, for a hint next to its number.
pub fn service_name(port: u16) -> Option<&'static str> {
    Some(match port {
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => "SMTP",
        53 => "DNS",
        80 | 81 | 8000 | 8080 | 8081 | 8888 => "HTTP",
        110 => "POP3",
        139 => "NetBIOS",
        143 => "IMAP",
        443 | 8443 | 9443 => "HTTPS",
        445 => "SMB",
        548 => "AFP",
        554 | 8554 => "RTSP",
        631 => "IPP",
        993 => "IMAPS",
        995 => "POP3S",
        1400 => "Sonos",
        1883 => "MQTT",
        3000 => "Web app",
        3306 => "MySQL",
        3389 => "RDP",
        5000 | 5001 | 9000 | 9090 => "Web UI",
        5432 => "PostgreSQL",
        5800 | 5900 | 5901 => "VNC",
        5985 | 5986 => "WinRM",
        7000 => "AirPlay",
        8006 => "Proxmox",
        8008 | 8009 => "Cast",
        8123 => "Home Assistant",
        8883 => "MQTT/TLS",
        9100 => "Printer",
        32400 => "Plex",
        _ => return None,
    })
}

/// What a connection attempt found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PortState {
    Open,
    /// The host refused: it is there, the port is not.
    Closed,
    /// No answer in time, as when a firewall drops the attempt.
    Filtered,
    /// The host cannot be reached at all.
    Unreachable,
}

/// Tries one port.
pub async fn probe(ip: IpAddr, port: u16, timeout: Duration) -> PortState {
    let address = crate::scope::socket(ip, port);
    match tokio::time::timeout(timeout, TcpStream::connect(address)).await {
        Ok(Ok(_)) => PortState::Open,
        Ok(Err(error)) => match error.kind() {
            ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset => PortState::Closed,
            ErrorKind::TimedOut => PortState::Filtered,
            _ => PortState::Unreachable,
        },
        Err(_) => PortState::Filtered,
    }
}

/// Connection attempts at once on one host.
const PER_HOST: usize = 12;

/// Tries every port in `ports`, at most as many at once as `sockets` allows across the whole
/// scan. Returns the open and the filtered ports.
pub async fn scan(
    ip: IpAddr,
    ports: &PortSet,
    timeout: Duration,
    sockets: &Semaphore,
) -> (Vec<u16>, Vec<u16>) {
    // Some devices drop connections when too many arrive at once.
    let per_host = Semaphore::new(PER_HOST);
    let per_host = &per_host;
    let attempts = ports.iter().map(|port| async move {
        let (Ok(_host), Ok(_permit)) = (per_host.acquire().await, sockets.acquire().await) else {
            return (port, PortState::Unreachable);
        };
        (port, probe(ip, port, timeout).await)
    });
    let results = futures::future::join_all(attempts).await;
    let pick = |wanted| {
        results
            .iter()
            .filter(|(_, state)| *state == wanted)
            .map(|(port, _)| *port)
            .collect()
    };
    (pick(PortState::Open), pick(PortState::Filtered))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn specs_mix_ports_and_ranges() {
        let set: PortSet = "443, 22,8000-8003 ,22".parse().unwrap();
        assert_eq!(
            set.iter().collect::<Vec<_>>(),
            [22, 443, 8000, 8001, 8002, 8003]
        );
        assert_eq!(set.to_string(), "22,443,8000-8003");
        assert!(set.contains(8002));
        assert!(!set.contains(80));
        assert_eq!("80,81".parse::<PortSet>().unwrap().to_string(), "80,81");
        assert_eq!("".parse::<PortSet>().unwrap(), PortSet::default());
    }

    #[test]
    fn bad_specs_are_explained() {
        assert_eq!(
            "22,http".parse::<PortSet>(),
            Err(PortError::Invalid("http".to_owned()))
        );
        assert_eq!(
            "70000".parse::<PortSet>(),
            Err(PortError::OutOfRange("70000".to_owned()))
        );
        assert_eq!(
            "0".parse::<PortSet>(),
            Err(PortError::OutOfRange("0".to_owned()))
        );
        assert_eq!(
            "90-80".parse::<PortSet>(),
            Err(PortError::Invalid("90-80".to_owned()))
        );
    }

    #[test]
    fn presets_are_found_by_key_and_by_ports() {
        assert_eq!(PortSet::parse("web").unwrap(), Preset::Web.ports());
        assert_eq!(Preset::Common.ports().preset(), Some(Preset::Common));
        assert_eq!(PortSet::parse("22").unwrap().preset(), None);
        assert_eq!(Preset::WellKnown.ports().to_string(), "1-1024");
        for preset in Preset::ALL {
            assert_eq!(PortSet::parse(preset.key()).unwrap(), preset.ports());
        }
    }

    #[test]
    fn common_ports_have_names() {
        for port in Preset::Common.ports().iter() {
            assert!(service_name(port).is_some(), "{port}");
        }
        assert_eq!(service_name(1), None);
    }

    #[tokio::test]
    async fn open_and_closed_ports_are_told_apart() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = listener.local_addr().unwrap().port();
        let closed = {
            let spare = TcpListener::bind("127.0.0.1:0").await.unwrap();
            spare.local_addr().unwrap().port()
        };
        let ip = IpAddr::from([127, 0, 0, 1]);
        let timeout = Duration::from_secs(2);
        assert_eq!(probe(ip, open, timeout).await, PortState::Open);
        assert_eq!(probe(ip, closed, timeout).await, PortState::Closed);
        let sockets = Semaphore::new(4);
        let (found, filtered) =
            scan(ip, &PortSet::from(&[open, closed][..]), timeout, &sockets).await;
        assert_eq!(found, [open]);
        assert!(filtered.is_empty());
    }

    #[tokio::test]
    async fn ipv6_ports_are_probed() {
        let Ok(listener) = TcpListener::bind("[::1]:0").await else {
            return;
        };
        let open = listener.local_addr().unwrap().port();
        let ip = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
        assert_eq!(
            probe(ip, open, Duration::from_secs(2)).await,
            PortState::Open
        );
    }

    proptest! {
        #[test]
        fn specs_round_trip(ports in proptest::collection::vec(1u16.., 0..40)) {
            let set = PortSet::from(&ports[..]);
            prop_assert_eq!(set.to_string().parse::<PortSet>().unwrap(), set);
        }
    }
}
