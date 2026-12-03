//! What a scan learns about one host, and the patches that fill it in as answers arrive.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// A hardware address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    /// The vendor prefix (OUI) as one number.
    pub fn oui(self) -> u32 {
        let [a, b, c, ..] = self.0;
        u32::from_be_bytes([0, a, b, c])
    }

    /// Randomised ("private") addresses, as phones use per network, carry no vendor.
    pub fn is_local(self) -> bool {
        self.0[0] & 0b10 != 0
    }

    pub fn is_zero(self) -> bool {
        self.0 == [0; 6]
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, byte) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str(":")?;
            }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("“{0}” is not a MAC address like aa:bb:cc:dd:ee:ff")]
pub struct MacError(String);

impl FromStr for Mac {
    type Err = MacError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let error = || MacError(text.to_owned());
        let digits: String = text
            .chars()
            .filter(|c| !matches!(c, ':' | '-' | '.'))
            .collect();
        if !digits.is_ascii() || digits.len() != 12 {
            return Err(error());
        }
        let mut bytes = [0; 6];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte =
                u8::from_str_radix(&digits[index * 2..index * 2 + 2], 16).map_err(|_| error())?;
        }
        Ok(Mac(bytes))
    }
}

impl Serialize for Mac {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Mac {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// How far an IPv6 address reaches, from widest to narrowest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Ipv6Scope {
    /// Reachable from the internet, where firewalls allow.
    Global,
    /// Private to the network (`fc00::/7`).
    UniqueLocal,
    /// Only on the link (`fe80::/10`).
    LinkLocal,
}

impl Ipv6Scope {
    pub fn of(address: Ipv6Addr) -> Self {
        if address.is_unicast_link_local() {
            Self::LinkLocal
        } else if address.is_unique_local() {
            Self::UniqueLocal
        } else {
            Self::Global
        }
    }

    /// Sorts addresses widest first, so the one to show and connect to leads.
    pub fn rank(address: &Ipv6Addr) -> (Self, Ipv6Addr) {
        (Self::of(*address), *address)
    }
}

/// How a host answered pings.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct Ping {
    pub sent: u8,
    pub received: u8,
    /// Round trip times in milliseconds.
    pub rtt_ms: f32,
    pub min_ms: f32,
    pub max_ms: f32,
    pub ttl: Option<u8>,
}

impl Ping {
    /// The share of pings lost, from 0 to 1.
    pub fn loss(&self) -> f32 {
        if self.sent == 0 {
            0.0
        } else {
            1.0 - f32::from(self.received) / f32::from(self.sent)
        }
    }
}

/// What answered on an open port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Service {
    Http(Http),
    Tls(Tls),
    Ssh { version: String },
    Banner { text: String },
    Ipp(Ipp),
    Rtsp(Rtsp),
    Smb(Smb),
    Rdp(Rdp),
    Vnc(Vnc),
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Http {
    pub status: u16,
    pub server: Option<String>,
    pub title: Option<String>,
    pub tls: Option<Tls>,
}

/// A TLS certificate, read but not trusted.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Tls {
    pub subject: String,
    pub issuer: String,
    pub names: Vec<String>,
    /// Seconds since the Unix epoch.
    pub not_after: i64,
    pub self_signed: bool,
}

/// What a printer says about itself over IPP.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Ipp {
    pub make_and_model: Option<String>,
    /// The name it was given, such as "Office printer".
    pub name: Option<String>,
    pub location: Option<String>,
    /// Such as "idle" or "printing".
    pub state: Option<String>,
}

/// What a streaming server, mostly a camera, answers over RTSP.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Rtsp {
    pub status: u16,
    pub server: Option<String>,
    /// The realm it asks a login for, where cameras often put their model.
    pub realm: Option<String>,
    /// The name of the default stream.
    pub stream: Option<String>,
}

/// A Windows file share, or Samba.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Smb {
    /// The protocol version agreed on, such as "3.1.1".
    pub dialect: String,
    pub signing_required: bool,
    /// The NetBIOS computer name.
    pub computer: Option<String>,
    /// The domain or workgroup.
    pub domain: Option<String>,
    pub dns_name: Option<String>,
    /// The Windows version, such as "10.0 build 22631".
    pub windows: Option<String>,
}

/// How a remote desktop server wants clients to prove who they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RdpSecurity {
    /// Network Level Authentication: a login before the desktop is shown.
    #[default]
    Nla,
    /// TLS, with the login screen shown to anyone.
    Tls,
    /// The original RDP encryption, without TLS.
    Standard,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Rdp {
    pub security: RdpSecurity,
    /// The certificate, whose subject is usually the computer's name.
    pub certificate: Option<Tls>,
}

/// A VNC server and the ways it lets clients in.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Vnc {
    /// The protocol version, such as "3.8".
    pub version: String,
    /// The security types offered, by their RFB numbers.
    pub security: Vec<u8>,
}

impl Vnc {
    const NONE: u8 = 1;

    /// Whether anyone may connect without a password.
    pub fn open(&self) -> bool {
        self.security.contains(&Self::NONE)
    }

    /// The security types by name, each once.
    pub fn security_names(&self) -> Vec<&'static str> {
        let mut names = Vec::new();
        for &kind in &self.security {
            let name = match kind {
                Self::NONE => "no password",
                2 => "VNC password",
                5 | 6 => "RealVNC",
                16 => "Tight",
                17 | 113 | 117 => "UltraVNC",
                18 => "TLS",
                19 => "VeNCrypt",
                20 => "SASL",
                30 | 33 | 35 | 36 => "Apple",
                _ => "other",
            };
            if !names.contains(&name) {
                names.push(name);
            }
        }
        names
    }
}

impl Rdp {
    pub fn security_label(&self) -> &'static str {
        match self.security {
            RdpSecurity::Nla => "NLA required",
            RdpSecurity::Tls => "TLS without NLA",
            RdpSecurity::Standard => "standard security",
        }
    }
}

impl Service {
    /// One line for a table cell.
    pub fn summary(&self) -> String {
        match self {
            Service::Http(http) => {
                let mut parts = Vec::new();
                if let Some(title) = &http.title {
                    parts.push(title.clone());
                }
                if let Some(server) = &http.server {
                    parts.push(server.clone());
                }
                if parts.is_empty() {
                    parts.push(format!("HTTP {}", http.status));
                }
                parts.join(" · ")
            }
            Service::Tls(tls) => format!("TLS {}", tls.subject),
            Service::Ssh { version } | Service::Banner { text: version } => version.clone(),
            Service::Ipp(ipp) => joined(
                [&ipp.make_and_model, &ipp.location].into_iter().flatten(),
                || "IPP printer".to_owned(),
            ),
            Service::Rtsp(rtsp) => joined(
                [&rtsp.server, &rtsp.realm, &rtsp.stream]
                    .into_iter()
                    .flatten(),
                || format!("RTSP {}", rtsp.status),
            ),
            Service::Smb(smb) => {
                let mut parts = vec![format!("SMB {}", smb.dialect)];
                parts.extend(smb.computer.clone());
                parts.extend(
                    smb.windows
                        .as_ref()
                        .map(|version| format!("Windows {version}")),
                );
                parts.join(" · ")
            }
            Service::Rdp(rdp) => {
                let mut parts = vec![format!("RDP {}", rdp.security_label())];
                parts.extend(rdp.certificate.as_ref().map(|tls| tls.subject.clone()));
                parts.join(" · ")
            }
            Service::Vnc(vnc) => {
                let names = vnc.security_names();
                if names.is_empty() {
                    format!("VNC {}", vnc.version)
                } else {
                    format!("VNC {} · {}", vnc.version, names.join(", "))
                }
            }
        }
    }
}

fn joined<'a>(
    parts: impl Iterator<Item = &'a String>,
    fallback: impl FnOnce() -> String,
) -> String {
    let parts: Vec<&str> = parts.map(String::as_str).collect();
    if parts.is_empty() {
        fallback()
    } else {
        parts.join(" · ")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenPort {
    pub port: u16,
    pub service: Option<Service>,
}

/// What a host announces over multicast DNS.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Mdns {
    /// The host name, without `.local.`.
    pub name: Option<String>,
    /// Service types such as `_ipp._tcp`.
    pub services: Vec<String>,
    /// The friendliest instance name seen, such as "Living Room TV".
    pub instance: Option<String>,
    /// The model from TXT records, such as `md=Chromecast` or `model=MacBookPro18,1`.
    pub model: Option<String>,
}

/// What a host says about itself over SSDP / UPnP.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Upnp {
    pub friendly_name: Option<String>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub device_type: Option<String>,
    pub server: Option<String>,
}

/// What a host answers to a NetBIOS node status query.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NetBios {
    pub name: String,
    pub group: Option<String>,
    pub mac: Option<Mac>,
}

/// Everything known about one device, by the address it was found at.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Host {
    pub ip: IpAddr,
    pub alive: bool,
    /// More IPv6 addresses of the same device, global ones first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv6: Vec<Ipv6Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ping: Option<Ping>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<Mac>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open: Vec<OpenPort>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub filtered: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mdns: Option<Mdns>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upnp: Option<Upnp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netbios: Option<NetBios>,
}

/// One new fact about a host.
#[derive(Debug, Clone, PartialEq)]
pub enum HostPatch {
    /// The host answered something other than a ping, such as a multicast announcement.
    Seen,
    Ping(Ping),
    Hostname(String),
    Mac {
        mac: Mac,
        vendor: Option<String>,
    },
    Ports {
        open: Vec<u16>,
        filtered: Vec<u16>,
    },
    Service {
        port: u16,
        service: Service,
    },
    Mdns(Mdns),
    Upnp(Upnp),
    NetBios(NetBios),
    /// Another IPv6 address of the same device.
    Ipv6(Ipv6Addr),
}

impl Host {
    pub fn new(ip: impl Into<IpAddr>) -> Self {
        Self {
            ip: ip.into(),
            alive: false,
            ipv6: Vec::new(),
            ping: None,
            hostname: None,
            mac: None,
            vendor: None,
            open: Vec::new(),
            filtered: Vec::new(),
            mdns: None,
            upnp: None,
            netbios: None,
        }
    }

    pub fn apply(&mut self, patch: HostPatch) {
        match patch {
            HostPatch::Seen => self.alive = true,
            HostPatch::Ping(ping) => {
                self.alive |= ping.received > 0;
                self.ping = Some(ping);
            }
            HostPatch::Hostname(name) => self.hostname = Some(name),
            HostPatch::Mac { mac, vendor } => {
                self.alive = true;
                self.mac = Some(mac);
                self.vendor = vendor.or(self.vendor.take());
            }
            HostPatch::Ports { open, filtered } => {
                self.alive |= !open.is_empty();
                self.open = open
                    .into_iter()
                    .map(|port| OpenPort {
                        port,
                        service: self.service(port).cloned(),
                    })
                    .collect();
                self.filtered = filtered;
            }
            HostPatch::Service { port, service } => {
                if let Some(open) = self.open.iter_mut().find(|open| open.port == port) {
                    open.service = Some(service);
                }
            }
            HostPatch::Mdns(mdns) => {
                self.alive = true;
                let known = self.mdns.get_or_insert_with(Mdns::default);
                known.name = mdns.name.or(known.name.take());
                known.instance = mdns.instance.or(known.instance.take());
                known.model = mdns.model.or(known.model.take());
                for service in mdns.services {
                    if !known.services.contains(&service) {
                        known.services.push(service);
                    }
                }
                known.services.sort();
            }
            HostPatch::Upnp(upnp) => {
                self.alive = true;
                self.upnp = Some(upnp);
            }
            HostPatch::NetBios(netbios) => {
                self.alive = true;
                if self.mac.is_none() {
                    self.mac = netbios.mac;
                }
                self.netbios = Some(netbios);
            }
            HostPatch::Ipv6(address) => {
                if self.ip != IpAddr::V6(address) && !self.ipv6.contains(&address) {
                    self.ipv6.push(address);
                    self.ipv6.sort_by_key(Ipv6Scope::rank);
                }
            }
        }
    }

    /// All the IPv6 addresses of the device: the one it was found at, when IPv6, then the others.
    pub fn ipv6_addresses(&self) -> impl Iterator<Item = Ipv6Addr> + '_ {
        let found = match self.ip {
            IpAddr::V6(address) => Some(address),
            IpAddr::V4(_) => None,
        };
        found.into_iter().chain(self.ipv6.iter().copied())
    }

    /// Keeps what arrived about this host before its probe did, such as a multicast announcement.
    pub fn merge(&mut self, earlier: Host) {
        self.alive |= earlier.alive;
        self.hostname = self.hostname.take().or(earlier.hostname);
        self.mdns = self.mdns.take().or(earlier.mdns);
        self.upnp = self.upnp.take().or(earlier.upnp);
        self.netbios = self.netbios.take().or(earlier.netbios);
        if self.open.is_empty() {
            self.open = earlier.open;
            self.filtered = earlier.filtered;
        }
        self.mac = self.mac.or(earlier.mac);
        self.vendor = self.vendor.take().or(earlier.vendor);
        for address in earlier.ipv6 {
            self.apply(HostPatch::Ipv6(address));
        }
    }

    pub fn service(&self, port: u16) -> Option<&Service> {
        self.open
            .iter()
            .find(|open| open.port == port)
            .and_then(|open| open.service.as_ref())
    }

    /// The friendliest name the host goes by: what it calls itself before what DNS says.
    pub fn name(&self) -> Option<&str> {
        let upnp = self
            .upnp
            .as_ref()
            .and_then(|upnp| upnp.friendly_name.as_deref());
        let mdns = self.mdns.as_ref();
        let presentable = |name: &&str| presentable(name);
        mdns.and_then(|mdns| mdns.instance.as_deref())
            .filter(presentable)
            .or(upnp.filter(presentable))
            .or_else(|| {
                mdns.and_then(|mdns| mdns.name.as_deref())
                    .filter(presentable)
            })
            .or(self
                .netbios
                .as_ref()
                .map(|netbios| netbios.name.as_str())
                .filter(presentable))
            .or(self.services().find_map(|service| match service {
                Service::Smb(smb) => smb.computer.as_deref().filter(presentable),
                _ => None,
            }))
            .or(self.hostname.as_deref().filter(presentable))
    }

    /// The model, when the host told it.
    pub fn model(&self) -> Option<String> {
        let upnp = self.upnp.as_ref().and_then(|upnp| {
            let model = upnp.model.as_deref()?;
            Some(match &upnp.manufacturer {
                Some(maker) if !model.starts_with(maker.as_str()) => format!("{maker} {model}"),
                _ => model.to_owned(),
            })
        });
        upnp.or_else(|| self.mdns.as_ref()?.model.clone())
            .or_else(|| {
                self.services().find_map(|service| match service {
                    Service::Ipp(ipp) => ipp.make_and_model.clone(),
                    _ => None,
                })
            })
    }

    pub fn open_ports(&self) -> impl Iterator<Item = u16> + '_ {
        self.open.iter().map(|open| open.port)
    }

    /// What answered on the open ports.
    pub fn services(&self) -> impl Iterator<Item = &Service> + '_ {
        self.open.iter().filter_map(|open| open.service.as_ref())
    }
}

/// Whether a name reads as a name, not as `_gateway` or an identifier like
/// `sonosRINCON_000E5871154601400`.
pub fn presentable(name: &str) -> bool {
    let longest_hex_run = name
        .split(|c: char| !c.is_ascii_hexdigit())
        .map(str::len)
        .max()
        .unwrap_or(0);
    !name.is_empty() && !name.starts_with('_') && longest_hex_run < 10
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host() -> Host {
        Host::new(std::net::Ipv4Addr::new(192, 168, 1, 20))
    }

    #[test]
    fn macs_read_common_spellings() {
        let mac: Mac = "AA-BB-CC-00-11-22".parse().unwrap();
        assert_eq!(mac.to_string(), "aa:bb:cc:00:11:22");
        assert_eq!("aabb.cc00.1122".parse::<Mac>().unwrap(), mac);
        assert_eq!(mac.oui(), 0x00aa_bbcc);
        assert!(mac.is_local());
        assert!(!"00:11:22:33:44:55".parse::<Mac>().unwrap().is_local());
        assert!("00:11:22".parse::<Mac>().is_err());
        assert!("zz:11:22:33:44:55".parse::<Mac>().is_err());
        assert!("aéaaaaaaaaa".parse::<Mac>().is_err());
        let json = serde_json::to_string(&mac).unwrap();
        assert_eq!(json, "\"aa:bb:cc:00:11:22\"");
        assert_eq!(serde_json::from_str::<Mac>(&json).unwrap(), mac);
    }

    #[test]
    fn loss_counts_unanswered_pings() {
        let ping = Ping {
            sent: 4,
            received: 3,
            ..Ping::default()
        };
        assert!((ping.loss() - 0.25).abs() < f32::EPSILON);
        assert!(Ping::default().loss().abs() < f32::EPSILON);
    }

    #[test]
    fn patches_fill_in_a_host() {
        let mut host = host();
        host.apply(HostPatch::Ping(Ping {
            sent: 2,
            received: 0,
            ..Ping::default()
        }));
        assert!(!host.alive);
        host.apply(HostPatch::Ports {
            open: vec![22, 80],
            filtered: vec![443],
        });
        assert!(host.alive);
        host.apply(HostPatch::Service {
            port: 80,
            service: Service::Http(Http {
                status: 200,
                title: Some("Router".to_owned()),
                ..Http::default()
            }),
        });
        assert_eq!(host.service(80).unwrap().summary(), "Router");
        assert_eq!(host.open_ports().collect::<Vec<_>>(), [22, 80]);
        // A second port scan keeps what is known about the ports that stayed open.
        host.apply(HostPatch::Ports {
            open: vec![80],
            filtered: vec![],
        });
        assert!(host.service(80).is_some());
    }

    #[test]
    fn announced_names_win_over_dns() {
        let mut host = host();
        host.apply(HostPatch::Hostname("dhcp-20.lan".to_owned()));
        assert_eq!(host.name(), Some("dhcp-20.lan"));
        host.apply(HostPatch::NetBios(NetBios {
            name: "DESKTOP-1".to_owned(),
            group: None,
            mac: Some(Mac([0, 1, 2, 3, 4, 5])),
        }));
        assert_eq!(host.name(), Some("DESKTOP-1"));
        assert_eq!(host.mac, Some(Mac([0, 1, 2, 3, 4, 5])));
        host.apply(HostPatch::Mdns(Mdns {
            name: Some("desk".to_owned()),
            services: vec!["_ssh._tcp".to_owned()],
            ..Mdns::default()
        }));
        assert_eq!(host.name(), Some("desk"));
        host.apply(HostPatch::Mdns(Mdns {
            instance: Some("Sam's Desk".to_owned()),
            services: vec!["_smb._tcp".to_owned(), "_ssh._tcp".to_owned()],
            ..Mdns::default()
        }));
        let mdns = host.mdns.as_ref().unwrap();
        assert_eq!(mdns.services, ["_smb._tcp", "_ssh._tcp"]);
        assert_eq!(mdns.name.as_deref(), Some("desk"));
        assert_eq!(host.name(), Some("Sam's Desk"));
    }

    #[test]
    fn identifiers_are_no_names() {
        assert!(!presentable("_gateway"));
        assert!(!presentable("sonosRINCON_000E5871154601400"));
        assert!(presentable("Living Room"));
        assert!(presentable("dc-01"));
        let mut host = host();
        host.apply(HostPatch::Hostname("_gateway".to_owned()));
        assert_eq!(host.name(), None);
    }

    #[test]
    fn models_name_their_maker_once() {
        let mut host = host();
        host.apply(HostPatch::Upnp(Upnp {
            manufacturer: Some("Sonos".to_owned()),
            model: Some("One".to_owned()),
            ..Upnp::default()
        }));
        assert_eq!(host.model().as_deref(), Some("Sonos One"));
        host.apply(HostPatch::Upnp(Upnp {
            manufacturer: Some("Sonos".to_owned()),
            model: Some("Sonos Five".to_owned()),
            ..Upnp::default()
        }));
        assert_eq!(host.model().as_deref(), Some("Sonos Five"));
    }

    #[test]
    fn services_name_and_model_the_host() {
        let mut host = host();
        host.apply(HostPatch::Ports {
            open: vec![445, 631],
            filtered: vec![],
        });
        host.apply(HostPatch::Service {
            port: 445,
            service: Service::Smb(Smb {
                dialect: "3.1.1".to_owned(),
                computer: Some("DESKTOP-1".to_owned()),
                windows: Some("10.0 build 22631".to_owned()),
                ..Smb::default()
            }),
        });
        host.apply(HostPatch::Service {
            port: 631,
            service: Service::Ipp(Ipp {
                make_and_model: Some("HP LaserJet M404".to_owned()),
                ..Ipp::default()
            }),
        });
        assert_eq!(host.name(), Some("DESKTOP-1"));
        assert_eq!(host.model().as_deref(), Some("HP LaserJet M404"));
        assert_eq!(
            host.service(445).unwrap().summary(),
            "SMB 3.1.1 · DESKTOP-1 · Windows 10.0 build 22631"
        );
    }

    #[test]
    fn new_services_summarise_in_one_line() {
        assert_eq!(Service::Ipp(Ipp::default()).summary(), "IPP printer");
        let rtsp = Rtsp {
            status: 401,
            ..Rtsp::default()
        };
        assert_eq!(Service::Rtsp(rtsp.clone()).summary(), "RTSP 401");
        let rtsp = Rtsp {
            server: Some("Hikvision-Webs".to_owned()),
            realm: Some("IP Camera(C6214)".to_owned()),
            ..rtsp
        };
        assert_eq!(
            Service::Rtsp(rtsp).summary(),
            "Hikvision-Webs · IP Camera(C6214)"
        );
        let rdp = Rdp {
            security: RdpSecurity::Tls,
            certificate: Some(Tls {
                subject: "DESK".to_owned(),
                ..Tls::default()
            }),
        };
        assert_eq!(Service::Rdp(rdp).summary(), "RDP TLS without NLA · DESK");
        let vnc = Vnc {
            version: "3.8".to_owned(),
            security: vec![30, 35, 2, 1],
        };
        assert!(vnc.open());
        assert_eq!(
            Service::Vnc(vnc).summary(),
            "VNC 3.8 · Apple, VNC password, no password"
        );
    }

    #[test]
    fn services_keep_their_kind_in_json() {
        let service = Service::Rdp(Rdp::default());
        let json = serde_json::to_string(&service).unwrap();
        assert_eq!(
            json,
            r#"{"kind":"rdp","security":"nla","certificate":null}"#
        );
        assert_eq!(serde_json::from_str::<Service>(&json).unwrap(), service);
    }

    #[test]
    fn summaries_fall_back_to_the_status() {
        let http = Service::Http(Http {
            status: 404,
            ..Http::default()
        });
        assert_eq!(http.summary(), "HTTP 404");
        let ssh = Service::Ssh {
            version: "SSH-2.0-OpenSSH_9.6".to_owned(),
        };
        assert_eq!(ssh.summary(), "SSH-2.0-OpenSSH_9.6");
    }
}
