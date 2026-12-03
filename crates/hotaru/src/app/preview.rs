//! Renders the window with a made-up network, without a display. Every view is built and drawn;
//! with `HOTARU_PREVIEW=<folder>` the pictures are written there to look at.

use std::net::IpAddr;

use hotaru_scan::history::{Change, Seen, Snapshot};
use hotaru_scan::host::{Http, Ipp, Mdns, NetBios, Ping, Service, Smb, Tls, Upnp};
use hotaru_scan::{Host, HostPatch, Mac, ScanEvent};
use hotaru_ui::Palette;
use iced::Theme;

use super::scan::Results;
use super::{App, Card, style};

fn ip(last: u8) -> IpAddr {
    IpAddr::from([192, 168, 1, last])
}

fn host(last: u8, rtt: f32, mac: [u8; 6], vendor: &str) -> Host {
    let mut host = Host::new(ip(last));
    host.apply(HostPatch::Ping(Ping {
        sent: 2,
        received: 2,
        rtt_ms: rtt,
        min_ms: rtt * 0.8,
        max_ms: rtt * 1.3,
        ttl: Some(64),
    }));
    host.apply(HostPatch::Mac {
        mac: Mac(mac),
        vendor: (!vendor.is_empty()).then(|| vendor.to_owned()),
    });
    host
}

fn ports(host: &mut Host, open: &[u16]) {
    host.apply(HostPatch::Ports {
        open: open.to_vec(),
        filtered: vec![],
    });
}

fn printer() -> Host {
    let mut printer = host(23, 2.1, [0x30, 0x05, 0x5c, 9, 8, 7], "Brother");
    ports(&mut printer, &[80, 443, 631, 9100]);
    printer.apply(HostPatch::Mdns(Mdns {
        name: Some("BRW30055C".to_owned()),
        services: vec!["_ipp._tcp".to_owned()],
        instance: Some("Brother HL-L2350DW".to_owned()),
        model: Some("Brother HL-L2350DW series".to_owned()),
    }));
    printer.apply(HostPatch::Service {
        port: 631,
        service: Service::Ipp(Ipp {
            make_and_model: Some("Brother HL-L2350DW series".to_owned()),
            name: Some("Office printer".to_owned()),
            location: Some("Study".to_owned()),
            state: Some("idle".to_owned()),
        }),
    });
    printer
}

fn network() -> Vec<Host> {
    let mut router = host(1, 0.6, [0xd8, 0x33, 0xb7, 1, 2, 3], "Sagemcom Broadband");
    ports(&mut router, &[53, 80, 443]);
    router.apply(HostPatch::Service {
        port: 80,
        service: Service::Http(Http {
            status: 200,
            server: Some("lighttpd".to_owned()),
            title: Some("Internet Box".to_owned()),
            tls: None,
        }),
    });
    let mut nas = host(10, 0.3, [0, 0x11, 0x32, 0x55, 0x2b, 0xcb], "Synology");
    ports(&mut nas, &[22, 80, 443, 445, 5000]);
    nas.apply(HostPatch::NetBios(NetBios {
        name: "HOMENAS".to_owned(),
        group: Some("WORKGROUP".to_owned()),
        mac: None,
    }));
    nas.apply(HostPatch::Mdns(Mdns {
        name: Some("homenas".to_owned()),
        services: vec!["_smb._tcp".to_owned(), "_http._tcp".to_owned()],
        instance: None,
        model: Some("DS216+".to_owned()),
    }));
    nas.apply(HostPatch::Service {
        port: 445,
        service: Service::Smb(Smb {
            dialect: "3.1.1".to_owned(),
            computer: Some("HOMENAS".to_owned()),
            domain: Some("WORKGROUP".to_owned()),
            ..Smb::default()
        }),
    });
    nas.apply(HostPatch::Service {
        port: 22,
        service: Service::Ssh {
            version: "SSH-2.0-OpenSSH_8.2".to_owned(),
        },
    });
    nas.apply(HostPatch::Service {
        port: 443,
        service: Service::Http(Http {
            status: 200,
            server: Some("nginx".to_owned()),
            title: Some("HomeNAS - Synology DiskStation".to_owned()),
            tls: Some(Tls {
                subject: "synology".to_owned(),
                issuer: "Synology Inc. CA".to_owned(),
                names: vec!["synology".to_owned()],
                not_after: 1_822_247_253,
                self_signed: false,
            }),
        }),
    });
    let printer = printer();
    let mut speaker = host(41, 7.4, [0xb8, 0xe9, 0x37, 0x30, 0x4d, 0xce], "Sonos");
    ports(&mut speaker, &[1400]);
    speaker.apply(HostPatch::Upnp(Upnp {
        friendly_name: Some("Living Room".to_owned()),
        manufacturer: Some("Sonos, Inc.".to_owned()),
        model: Some("Sonos One".to_owned()),
        device_type: Some("ZonePlayer".to_owned()),
        server: None,
    }));
    let mut tv = host(42, 12.0, [0xdc, 0xe5, 0x5b, 3, 3, 3], "Google");
    ports(&mut tv, &[8008, 8009]);
    tv.apply(HostPatch::Mdns(Mdns {
        name: None,
        services: vec!["_googlecast._tcp".to_owned()],
        instance: Some("Kitchen TV".to_owned()),
        model: Some("Chromecast".to_owned()),
    }));
    let phone = host(57, 148.0, [0x5a, 0x59, 0xc3, 0x49, 0xb9, 0x0c], "");
    let mut hass = host(60, 0.4, [0x02, 0x45, 0xc6, 0x8b, 0x80, 0x4c], "");
    ports(&mut hass, &[22, 1883, 8123]);
    hass.apply(HostPatch::Hostname("homeassistant".to_owned()));
    let mut desk = host(77, 0.9, [0xe8, 0x97, 0x44, 0x3f, 0xd9, 0xad], "Lenovo");
    ports(&mut desk, &[22, 3389]);
    desk.apply(HostPatch::Hostname("desk.lan".to_owned()));
    let mut camera = host(88, 31.0, [0x78, 0x8c, 0xb5, 0x1c, 0xd2, 0x94], "TP-Link");
    ports(&mut camera, &[443, 554]);
    let quiet = Host::new(ip(90));
    for address in [
        "2001:db8:1::10",
        "fd00:abcd:1234:5678:9abc:def0:1234:5678",
        "fe80::211:32ff:fe55:2bcb",
    ] {
        nas.apply(HostPatch::Ipv6(address.parse().unwrap()));
    }
    hass.apply(HostPatch::Ipv6(
        "fe80::8ab3:da8a:a3c0:c342".parse().unwrap(),
    ));
    let tablet = tablet();
    vec![
        router, nas, printer, speaker, tv, phone, hass, desk, camera, quiet, tablet,
    ]
}

/// A device seen only over IPv6.
fn tablet() -> Host {
    let mut tablet = Host::new("2001:db8:1::5c3a:9e1f".parse::<IpAddr>().unwrap());
    tablet.apply(HostPatch::Ping(Ping {
        sent: 2,
        received: 2,
        rtt_ms: 21.0,
        min_ms: 18.0,
        max_ms: 25.0,
        ttl: None,
    }));
    tablet.apply(HostPatch::Mac {
        mac: Mac([0x8e, 0xd6, 0x1c, 0xdf, 0x69, 0x93]),
        vendor: None,
    });
    tablet.apply(HostPatch::Ipv6(
        "fe80::8cd6:1cff:fedf:6993".parse().unwrap(),
    ));
    tablet
}

fn demo(palette: Palette) -> App {
    let (mut app, _) = App::new();
    app.palette = palette;
    app.theme = style::theme(palette);
    app.card = None;
    app.targets = "192.168.1.0/24".to_owned();
    app.parsed = super::parse(&app.targets);
    let previous = Snapshot {
        targets: "192.168.1.0/24".to_owned(),
        ports: "common".to_owned(),
        taken: 1_764_590_000,
        hosts: vec![Seen {
            ip: ip(31),
            ipv6: Vec::new(),
            mac: Some(Mac([1, 2, 3, 4, 5, 6])),
            name: Some("old-laptop".to_owned()),
            ports: vec![],
            ping: None,
        }],
    };
    app.history = vec![previous.clone()];
    let mut results = Results::new(
        "192.168.1.0/24".to_owned(),
        "common".to_owned(),
        Some(previous),
    );
    results.apply(ScanEvent::Started { total: 254 });
    for host in network() {
        results.apply(ScanEvent::Probed(Box::new(host)));
    }
    results.finish(std::time::Duration::from_millis(6400), false);
    results.changes.insert(
        ip(88),
        Change::Ports {
            opened: vec![554],
            closed: vec![],
        },
    );
    app.results = results;
    app.inventory.set_label(
        ip(10),
        Some(Mac([0, 0x11, 0x32, 0x55, 0x2b, 0xcb])),
        "HomeNAS",
        1_700_000_000,
    );
    app.selected = Some(ip(10));
    app.label_draft = "HomeNAS".to_owned();
    app.label_original = "HomeNAS".to_owned();
    app
}

/// The headless renderer is not safe to use from several tests at once.
static RENDERER: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn render(app: &App, name: &str) {
    render_hovering(app, name, None);
}

/// Renders with the pointer resting on the text `over`, moved by `shift` pixels to the side.
fn render_hovering(app: &App, name: &str, over: Option<(&str, f32)>) {
    let _one_at_a_time = RENDERER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let theme: Theme = app.theme.clone();
    let mut simulator = iced_test::simulator::Simulator::with_size(
        iced::Settings::default(),
        iced::Size::new(1280.0, 800.0),
        app.view(),
    );
    if let Some((label, shift)) = over {
        let bounds = simulator.find(label).expect("the label is shown").bounds();
        let point = iced::Point::new(bounds.center_x() + shift, bounds.center_y());
        simulator.point_at(point);
        let _ = simulator.simulate([iced::Event::Mouse(iced::mouse::Event::CursorMoved {
            position: point,
        })]);
    }
    let snapshot = simulator.snapshot(&theme).expect("the window draws");
    if let Ok(folder) = std::env::var("HOTARU_PREVIEW") {
        let folder = std::path::Path::new(&folder);
        // The snapshot names its file after the renderer too, as `<name>-<renderer>.png`.
        for entry in std::fs::read_dir(folder).into_iter().flatten().flatten() {
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with(&format!("{name}-"))
            {
                let _ = std::fs::remove_file(entry.path());
            }
        }
        let path = folder.join(name);
        assert!(snapshot.matches_image(&path).expect("the picture saves"));
    }
}

#[test]
fn the_window_draws_in_both_schemes() {
    render(&demo(Palette::DARK), "results-dark");
    render(&demo(Palette::LIGHT), "results-light");
}

#[test]
fn the_scan_options_draw_in_both_schemes() {
    for (palette, name) in [
        (Palette::DARK, "options-dark"),
        (Palette::LIGHT, "options-light"),
    ] {
        let mut app = demo(palette);
        app.selected = None;
        app.settings.scan.discovery = false;
        app.scan_options = true;
        render(&app, name);
    }
}

#[test]
fn the_ping_warning_draws_closed_and_open() {
    let mut app = demo(Palette::DARK);
    app.selected = None;
    app.results.icmp_unavailable = true;
    render(&app, "ping-warning");
    let _ = app.update(super::Message::TogglePingFix);
    assert!(app.ping_fix);
    render(&app, "ping-fix-dark");
    app.palette = Palette::LIGHT;
    app.theme = style::theme(Palette::LIGHT);
    render(&app, "ping-fix-light");
}

#[test]
fn every_card_draws() {
    let mut app = demo(Palette::DARK);
    app.selected = None;
    for (card, name) in [
        (Card::Settings, "settings"),
        (Card::About, "about"),
        (Card::SaveRange, "save-range"),
        (Card::ConfirmLarge(65_534), "confirm"),
        (Card::ConfirmClearHistory, "confirm-clear-history"),
        (Card::Notice, "notice"),
    ] {
        app.card = Some(card);
        render(&app, name);
    }
}

#[test]
fn saved_port_lists_draw() {
    let mut app = demo(Palette::DARK);
    app.selected = None;
    app.settings.save_port_list("Printers", "515,631,9100");
    app.settings.save_port_list("Cameras", "80,554,8000,8554");
    render(&app, "ports-saved");
    app.settings.ports = super::Ports::Custom;
    app.settings.custom_ports = "22,80,8080-8090".to_owned();
    render(&app, "ports-custom");
    app.ports_name = "Dev servers".to_owned();
    app.card = Some(Card::SavePorts);
    render(&app, "save-ports");
    app.card = Some(Card::Settings);
    render(&app, "settings-ports");
}

#[test]
fn hints_explain_the_targets_and_ports() {
    let mut app = demo(Palette::DARK);
    app.selected = None;
    render_hovering(&app, "hint-ports", Some(("254 hosts", 150.0)));
    render_hovering(&app, "hint-count", Some(("254 hosts", 0.0)));
    render_hovering(&app, "hint-targets", Some(("254 hosts", -48.0)));
    app.ports_menu = true;
    render_hovering(&app, "hint-ports-open", Some(("254 hosts", 150.0)));
}

#[test]
fn an_empty_window_invites_a_scan() {
    let mut app = demo(Palette::DARK);
    app.results = Results::default();
    app.selected = None;
    render(&app, "empty");
}

#[test]
fn two_past_scans_draw_compared() {
    let mut app = demo(Palette::DARK);
    let after = app.results.snapshot(1_764_680_000);
    let mut before = Snapshot {
        taken: 1_764_590_000,
        hosts: after
            .hosts
            .iter()
            .filter(|seen| seen.ip != ip(88))
            .cloned()
            .collect(),
        ..after.clone()
    };
    before.hosts.push(Seen {
        ip: ip(31),
        ipv6: Vec::new(),
        mac: Some(Mac([0x00, 0x11, 0x32, 4, 5, 6])),
        name: Some("old-nas".to_owned()),
        ports: vec![22, 445, 5000],
        ping: Some(hotaru_scan::host::Ping {
            sent: 2,
            received: 2,
            rtt_ms: 1.4,
            ..hotaru_scan::host::Ping::default()
        }),
    });
    if let Some(nas) = before.hosts.iter_mut().find(|seen| seen.ip == ip(10)) {
        nas.ports.retain(|&port| port != 443);
        nas.ports.push(8080);
    }
    app.history = vec![before, after];
    let _ = app.update(super::Message::ShowPast(1));
    let _ = app.update(super::Message::CompareWith(0));
    let _ = app.update(super::Message::Select(ip(31)));
    render(&app, "compare-gone");
    let _ = app.update(super::Message::Select(ip(10)));
    render(&app, "compare-ports");
}

#[test]
fn a_long_list_keeps_its_scrollbar_beside_the_rows() {
    let mut app = demo(Palette::DARK);
    for last in 100..160 {
        let mut extra = host(last, 2.0, [2, 0, 0, 0, 0, last], "Espressif");
        ports(&mut extra, &[80]);
        app.results.apply(ScanEvent::Probed(Box::new(extra)));
    }
    app.selected = None;
    app.scroll = (0.0, 560.0);
    render(&app, "long-list");
}
