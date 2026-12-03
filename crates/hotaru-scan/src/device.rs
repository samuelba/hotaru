//! A best guess at what kind of device a host is, from what it announces, its vendor and its
//! open ports.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::host::{Host, Mac, Service};
use crate::interfaces;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum Kind {
    ThisComputer,
    Router,
    Printer,
    Tv,
    Speaker,
    Camera,
    Nas,
    Phone,
    Computer,
    Server,
    SmartHome,
    #[default]
    Unknown,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::ThisComputer => "This computer",
            Kind::Router => "Router",
            Kind::Printer => "Printer",
            Kind::Tv => "TV / Cast",
            Kind::Speaker => "Speaker",
            Kind::Camera => "Camera",
            Kind::Nas => "NAS",
            Kind::Phone => "Phone / Tablet",
            Kind::Computer => "Computer",
            Kind::Server => "Server",
            Kind::SmartHome => "Smart home",
            Kind::Unknown => "Unknown",
        }
    }
}

const PHONE_VENDORS: &[&str] = &[
    "apple",
    "samsung",
    "xiaomi",
    "oneplus",
    "oppo",
    "vivo",
    "huawei",
    "honor",
    "motorola",
    "google",
    "realme",
    "fairphone",
    "nothing",
];
const CAMERA_VENDORS: &[&str] = &[
    "hikvision",
    "dahua",
    "axis",
    "reolink",
    "amcrest",
    "hanwha",
    "wyze",
    "arlo",
];
/// Words cameras and recorders put in their RTSP server name or login realm.
const CAMERA_WORDS: &[&str] = &["camera", "ipcam", "nvr", "dvr"];
const NAS_VENDORS: &[&str] = &["synology", "qnap", "western digital", "buffalo", "asustor"];
const SMART_HOME_VENDORS: &[&str] = &[
    "espressif",
    "tuya",
    "shelly",
    "philips lighting",
    "signify",
    "ikea",
    "sonoff",
    "itead",
    "nest",
    "ecobee",
    "tado",
    "amazon",
];
const SPEAKER_VENDORS: &[&str] = &[
    "sonos",
    "bose",
    "harman",
    "denon",
    "yamaha",
    "bang & olufsen",
];
const ROUTER_VENDORS: &[&str] = &[
    "avm",
    "ubiquiti",
    "netgear",
    "tp-link",
    "mikrotik",
    "zyxel",
    "draytek",
    "routerboard",
];

/// What the scanning machine knows about its own network.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Known {
    pub gateways: Vec<IpAddr>,
    /// This machine's own addresses.
    pub own: Vec<IpAddr>,
}

impl Known {
    pub fn detect() -> Self {
        let machine = interfaces::Machine::read();
        Self {
            gateways: machine.gateways(),
            own: machine
                .own_addresses()
                .into_iter()
                .map(|(address, _)| address)
                .collect(),
        }
    }
}

/// What `host` most likely is.
pub fn classify(host: &Host, known: &Known) -> Kind {
    if known.own.contains(&host.ip) {
        return Kind::ThisComputer;
    }
    let gateway = known.gateways.contains(&host.ip);
    let services: Vec<&str> = host
        .mdns
        .as_ref()
        .map(|mdns| mdns.services.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let announces = |kinds: &[&str]| kinds.iter().any(|kind| services.contains(kind));
    let open = |ports: &[u16]| {
        ports
            .iter()
            .any(|port| host.open_ports().any(|p| p == *port))
    };
    let vendor = host.vendor.as_deref().unwrap_or_default().to_lowercase();
    let made_by = |makers: &[&str]| makers.iter().any(|maker| vendor.contains(maker));
    let upnp_kind = host
        .upnp
        .as_ref()
        .and_then(|upnp| upnp.device_type.as_deref())
        .unwrap_or_default();
    let model = host.model().unwrap_or_default().to_lowercase();
    let runs = |wanted: fn(&Service) -> bool| host.services().any(wanted);

    if gateway || upnp_kind == "InternetGatewayDevice" {
        return Kind::Router;
    }
    if announces(&[
        "_ipp._tcp",
        "_ipps._tcp",
        "_printer._tcp",
        "_pdl-datastream._tcp",
    ]) || open(&[9100, 631])
        || upnp_kind == "Printer"
        || runs(prints)
    {
        return Kind::Printer;
    }
    if announces(&["_googlecast._tcp", "_androidtvremote2._tcp"])
        || open(&[8008, 8009])
        || model.contains("tv")
    {
        return Kind::Tv;
    }
    if announces(&["_sonos._tcp", "_spotify-connect._tcp"])
        || open(&[1400])
        || made_by(SPEAKER_VENDORS)
        || (announces(&["_raop._tcp"]) && !announces(&["_airplay._tcp"]))
    {
        return Kind::Speaker;
    }
    if announces(&["_airplay._tcp"]) && !announces(&["_companion-link._tcp"]) {
        return Kind::Tv;
    }
    if streams_as_camera(host) {
        return Kind::Camera;
    }
    if made_by(NAS_VENDORS) || model.contains("nas") || (open(&[5000, 5001]) && open(&[445, 548])) {
        return Kind::Nas;
    }
    if open(&[554]) || made_by(CAMERA_VENDORS) || runs(streams) {
        return Kind::Camera;
    }
    if announces(&[
        "_hap._tcp",
        "_homekit._tcp",
        "_hue._tcp",
        "_esphomelib._tcp",
        "_home-assistant._tcp",
    ]) || open(&[1883, 8883, 8123])
        || made_by(SMART_HOME_VENDORS)
    {
        return Kind::SmartHome;
    }
    if announces(&[
        "_rfb._tcp",
        "_workstation._tcp",
        "_device-info._tcp",
        "_smb._tcp",
    ]) || open(&[3389, 5900])
        || host.netbios.is_some()
        || runs(shares_a_desktop)
    {
        return Kind::Computer;
    }
    if open(&[8006]) || (open(&[22]) && open(&[80, 443, 3306, 5432])) {
        return Kind::Server;
    }
    if announces(&["_companion-link._tcp"])
        || (host.open.is_empty() && (made_by(PHONE_VENDORS) || host.mac.is_some_and(Mac::is_local)))
    {
        return Kind::Phone;
    }
    if made_by(ROUTER_VENDORS) && open(&[22, 53, 80, 443]) {
        return Kind::Router;
    }
    if open(&[22]) {
        return Kind::Computer;
    }
    Kind::Unknown
}

fn prints(service: &Service) -> bool {
    matches!(service, Service::Ipp(_))
}

fn streams(service: &Service) -> bool {
    matches!(service, Service::Rtsp(_))
}

/// Whether an RTSP server names a camera maker or calls itself a camera.
fn streams_as_camera(host: &Host) -> bool {
    host.services()
        .filter_map(|service| match service {
            Service::Rtsp(rtsp) => Some(rtsp),
            _ => None,
        })
        .flat_map(|rtsp| [&rtsp.server, &rtsp.realm])
        .flatten()
        .map(|text| text.to_lowercase())
        .any(|text| {
            text.split(|c: char| !c.is_alphanumeric()).any(|token| {
                CAMERA_VENDORS
                    .iter()
                    .chain(CAMERA_WORDS)
                    .any(|word| token.starts_with(word))
            })
        })
}

/// Remote desktops, and file shares that Windows answers.
fn shares_a_desktop(service: &Service) -> bool {
    match service {
        Service::Rdp(_) | Service::Vnc(_) => true,
        Service::Smb(smb) => smb.windows.is_some(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::host::{HostPatch, Ipp, Mdns, Rtsp, Smb, Upnp, Vnc};

    fn host() -> Host {
        Host::new(Ipv4Addr::new(192, 168, 1, 9))
    }

    fn gateway() -> Known {
        Known {
            gateways: vec![Ipv4Addr::new(192, 168, 1, 9).into()],
            own: vec![],
        }
    }

    fn with_ports(ports: &[u16]) -> Host {
        let mut host = host();
        host.apply(HostPatch::Ports {
            open: ports.to_vec(),
            filtered: vec![],
        });
        host
    }

    fn announcing(services: &[&str]) -> Host {
        let mut host = host();
        host.apply(HostPatch::Mdns(Mdns {
            services: services.iter().map(|&service| service.to_owned()).collect(),
            ..Mdns::default()
        }));
        host
    }

    #[test]
    fn this_computer_knows_itself() {
        let known = Known {
            gateways: vec![],
            own: vec![Ipv4Addr::new(192, 168, 1, 9).into()],
        };
        assert_eq!(classify(&with_ports(&[22]), &known), Kind::ThisComputer);
        let _ = Known::detect();
    }

    #[test]
    fn nas_boxes_with_camera_apps_stay_nas() {
        let mut nas = with_ports(&[554, 5000, 445]);
        nas.apply(HostPatch::Mac {
            mac: Mac([0, 0x11, 0x32, 1, 2, 3]),
            vendor: Some("Synology".to_owned()),
        });
        assert_eq!(classify(&nas, &Known::default()), Kind::Nas);
    }

    #[test]
    fn the_gateway_is_the_router() {
        assert_eq!(classify(&host(), &gateway()), Kind::Router);
        let mut upnp = host();
        upnp.apply(HostPatch::Upnp(Upnp {
            device_type: Some("InternetGatewayDevice".to_owned()),
            ..Upnp::default()
        }));
        assert_eq!(classify(&upnp, &Known::default()), Kind::Router);
    }

    #[test]
    fn announcements_decide_first() {
        assert_eq!(
            classify(&announcing(&["_ipp._tcp"]), &Known::default()),
            Kind::Printer
        );
        assert_eq!(
            classify(&announcing(&["_googlecast._tcp"]), &Known::default()),
            Kind::Tv
        );
        assert_eq!(
            classify(&announcing(&["_raop._tcp"]), &Known::default()),
            Kind::Speaker
        );
        assert_eq!(
            classify(
                &announcing(&["_airplay._tcp", "_raop._tcp"]),
                &Known::default()
            ),
            Kind::Tv
        );
        assert_eq!(
            classify(&announcing(&["_hap._tcp"]), &Known::default()),
            Kind::SmartHome
        );
        assert_eq!(
            classify(
                &announcing(&["_companion-link._tcp", "_airplay._tcp"]),
                &Known::default()
            ),
            Kind::Phone
        );
        assert_eq!(
            classify(&announcing(&["_smb._tcp"]), &Known::default()),
            Kind::Computer
        );
    }

    #[test]
    fn ports_decide_next() {
        assert_eq!(
            classify(&with_ports(&[9100]), &Known::default()),
            Kind::Printer
        );
        assert_eq!(
            classify(&with_ports(&[554, 80]), &Known::default()),
            Kind::Camera
        );
        assert_eq!(
            classify(&with_ports(&[5000, 445]), &Known::default()),
            Kind::Nas
        );
        assert_eq!(
            classify(&with_ports(&[3389]), &Known::default()),
            Kind::Computer
        );
        assert_eq!(
            classify(&with_ports(&[22, 443]), &Known::default()),
            Kind::Server
        );
        assert_eq!(
            classify(&with_ports(&[8123]), &Known::default()),
            Kind::SmartHome
        );
        assert_eq!(
            classify(&with_ports(&[22]), &Known::default()),
            Kind::Computer
        );
        assert_eq!(
            classify(&with_ports(&[80]), &Known::default()),
            Kind::Unknown
        );
    }

    fn serving(ports: &[u16], port: u16, service: Service) -> Host {
        let mut host = with_ports(ports);
        host.apply(HostPatch::Service { port, service });
        host
    }

    #[test]
    fn services_decide_on_unusual_ports() {
        let printer = serving(&[8631], 8631, Service::Ipp(Ipp::default()));
        assert_eq!(classify(&printer, &Known::default()), Kind::Printer);
        let stream = serving(&[8554], 8554, Service::Rtsp(Rtsp::default()));
        assert_eq!(classify(&stream, &Known::default()), Kind::Camera);
        let vnc = serving(&[5901], 5901, Service::Vnc(Vnc::default()));
        assert_eq!(classify(&vnc, &Known::default()), Kind::Computer);
    }

    #[test]
    fn cameras_that_say_so_are_cameras() {
        let recorder = serving(
            &[445, 554, 5000],
            554,
            Service::Rtsp(Rtsp {
                server: Some("Dahua Rtsp Server".to_owned()),
                ..Rtsp::default()
            }),
        );
        assert_eq!(classify(&recorder, &Known::default()), Kind::Camera);
        let media = serving(
            &[445, 554, 5000],
            554,
            Service::Rtsp(Rtsp {
                server: Some("Synology Media Server/Envr".to_owned()),
                ..Rtsp::default()
            }),
        );
        assert_eq!(classify(&media, &Known::default()), Kind::Nas);
    }

    #[test]
    fn windows_shares_are_computers_and_samba_alone_is_not() {
        let windows = serving(
            &[445],
            445,
            Service::Smb(Smb {
                windows: Some("10.0 build 22631".to_owned()),
                ..Smb::default()
            }),
        );
        assert_eq!(classify(&windows, &Known::default()), Kind::Computer);
        let samba = serving(&[445], 445, Service::Smb(Smb::default()));
        assert_eq!(classify(&samba, &Known::default()), Kind::Unknown);
    }

    #[test]
    fn quiet_devices_with_private_addresses_are_phones() {
        let mut phone = host();
        phone.apply(HostPatch::Mac {
            mac: Mac([0x5a, 1, 2, 3, 4, 5]),
            vendor: None,
        });
        assert_eq!(classify(&phone, &Known::default()), Kind::Phone);
        let mut apple = host();
        apple.apply(HostPatch::Mac {
            mac: Mac([0, 3, 0x93, 3, 4, 5]),
            vendor: Some("Apple".to_owned()),
        });
        assert_eq!(classify(&apple, &Known::default()), Kind::Phone);
        assert_eq!(Kind::Phone.label(), "Phone / Tablet");
    }
}
