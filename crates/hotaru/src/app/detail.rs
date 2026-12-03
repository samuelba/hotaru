//! The selected host in full: what it is called, how to reach it, what it runs, and buttons to
//! open, copy, wake or keep pinging it.

use hotaru_scan::device::{self, Kind};
use hotaru_scan::history::Change;
use hotaru_scan::host::{Ipp, Ipv6Scope, RdpSecurity, Rtsp, Service, Smb, Tls, Vnc};
use hotaru_scan::{Host, ports};
use hotaru_ui::icon::Icon;
use hotaru_ui::widget::{icon_button, secondary_button, small_icon_button};
use hotaru_ui::{GLOW, Palette, space};
use iced::mouse;
use iced::widget::canvas::{self, Frame, Path, Stroke};
use iced::widget::{Canvas, column, container, row, rule, scrollable, text, text_input};
use iced::{Alignment, Element, Length, Point, Rectangle, Renderer, Theme};

use super::{App, LivePing, Message, style, table, view};
use crate::desktop::open;

const WIDTH: f32 = 360.0;
const SPARK_HEIGHT: f32 = 56.0;

pub fn view<'a>(app: &'a App, host: &'a Host) -> Element<'a, Message> {
    let palette = app.palette;
    let kind = device::classify(host, &app.known);
    let mac = host.mac.or_else(|| app.inventory.mac_of(host.ip));
    let title = app
        .inventory
        .label(host.ip, host.mac)
        .or(host.name())
        .map_or_else(|| host.ip.to_string(), str::to_owned);

    let mut heading = column![
        text(title).size(18),
        text(kind_line(host, kind))
            .size(12)
            .style(style::muted(palette)),
    ]
    .spacing(2)
    .width(Length::Fill);
    if let Some(change) = app.results.changes.get(&host.ip) {
        let (label, tone) = table::change_badge(palette, change);
        heading = heading.push(style::badge(label, tone));
    }
    let top = row![
        style::icon(
            style::kind_icon(kind),
            28.0,
            if host.alive { GLOW } else { palette.muted }
        ),
        heading,
        icon_button(
            Icon::Close,
            "Close",
            palette,
            false,
            Some(Message::Deselect)
        ),
    ]
    .spacing(space::M)
    .align_y(Alignment::Start);

    let label = text_input("Give it a name…", &app.label_draft)
        .on_input(Message::LabelEdited)
        .on_submit(Message::LabelSaved)
        .padding([6.0, space::S])
        .size(13)
        .style(style::input(palette, false));

    let mut body = column![top, label].spacing(space::M);
    body = body.push(actions(app, host, mac));
    body = body.push(facts(app, host, mac));
    if let Some(ipv6) = ipv6(palette, host) {
        body = body.push(ipv6);
    }
    if let Some(before) = before(app, host) {
        body = body.push(before);
    }
    let change = app.results.changes.get(&host.ip);
    let rows = port_rows(host.open_ports(), change);
    if !rows.is_empty() || !host.filtered.is_empty() {
        body = body.push(services(app, host, &rows));
    }
    if let Some(mdns) = &host.mdns
        && !mdns.services.is_empty()
    {
        body = body.push(group(
            palette,
            "Announces",
            vec![
                text(mdns.services.join("  ·  "))
                    .size(12)
                    .style(style::muted(palette))
                    .into(),
            ],
        ));
    }
    body = body.push(live_ping(
        palette,
        app.live_ping.as_ref().filter(|live| live.ip == host.ip),
    ));

    container(
        scrollable(body.padding(space::M))
            .spacing(0.0)
            .height(Length::Fill),
    )
    .width(WIDTH)
    .height(Length::Fill)
    .style(style::panel(palette))
    .into()
}

fn kind_line(host: &Host, kind: Kind) -> String {
    let mut parts = vec![host.ip.to_string()];
    if kind != Kind::Unknown {
        parts.push(kind.label().to_owned());
    }
    if !host.alive {
        parts.push("not answering".to_owned());
    }
    parts.join(" · ")
}

fn actions<'a>(
    app: &'a App,
    host: &'a Host,
    mac: Option<hotaru_scan::Mac>,
) -> Element<'a, Message> {
    let palette = app.palette;
    let mut buttons: Vec<Element<'a, Message>> = open::actions(host)
        .into_iter()
        .map(|action| {
            let label = action.label.clone();
            secondary_button(label, palette, Message::Open(action))
        })
        .collect();
    for opener in &app.settings.openers {
        if let Some(action) = open::custom(&opener.name, &opener.command, host) {
            buttons.push(secondary_button(
                opener.name.clone(),
                palette,
                Message::Open(action),
            ));
        }
    }
    buttons.push(secondary_button(
        "Copy address",
        palette,
        Message::Copy(host.ip.to_string()),
    ));
    if let Some(mac) = mac {
        buttons.push(secondary_button("Wake", palette, Message::Wake(mac)));
    }
    let mut lines = column![].spacing(space::S);
    let mut line = row![].spacing(space::S);
    let mut count = 0;
    for button in buttons {
        if count == 3 {
            lines = lines.push(line);
            line = row![].spacing(space::S);
            count = 0;
        }
        line = line.push(button);
        count += 1;
    }
    lines.push(line).into()
}

fn facts<'a>(app: &'a App, host: &'a Host, mac: Option<hotaru_scan::Mac>) -> Element<'a, Message> {
    let palette = app.palette;
    let mut lines: Vec<(&str, String, bool)> = Vec::new();
    // IPv6 addresses are too long for this column; they get a group of their own.
    if host.ip.is_ipv4() {
        lines.push(("Address", host.ip.to_string(), true));
    }
    if let Some(mac) = mac {
        let note = if host.mac.is_none() {
            " (last seen)"
        } else {
            ""
        };
        lines.push(("MAC", format!("{mac}{note}"), true));
        if mac.is_local() {
            lines.push(("", "A private address the device made up".to_owned(), false));
        }
    }
    if let Some(vendor) = &host.vendor {
        lines.push(("Vendor", vendor.clone(), false));
    }
    if let Some(model) = host.model() {
        lines.push(("Model", model, false));
    }
    if let Some(name) = &host.hostname {
        lines.push(("DNS name", name.clone(), true));
    }
    if let Some(name) = host.mdns.as_ref().and_then(|mdns| mdns.name.as_ref()) {
        lines.push(("mDNS name", format!("{name}.local"), true));
    }
    if let Some(netbios) = &host.netbios {
        let group = netbios
            .group
            .as_ref()
            .map(|group| format!(" in {group}"))
            .unwrap_or_default();
        lines.push(("NetBIOS", format!("{}{group}", netbios.name), false));
    }
    if let Some(upnp) = &host.upnp
        && let Some(kind) = &upnp.device_type
    {
        lines.push(("UPnP", kind.clone(), false));
    }
    if let Some(ping) = host.ping.filter(|ping| ping.received > 0) {
        lines.push((
            "Ping",
            format!(
                "{:.1} ms (from {:.1} to {:.1}) · {:.0}% lost",
                ping.rtt_ms,
                ping.min_ms,
                ping.max_ms,
                ping.loss() * 100.0
            ),
            false,
        ));
        if let Some(ttl) = ping.ttl {
            lines.push(("TTL", ttl.to_string(), false));
        }
    }
    if let Some(seen) = app.inventory.get(host.ip, host.mac) {
        lines.push(("First seen", view::date(seen.first_seen), false));
    }
    let rows = lines.into_iter().map(|(label, value, copy)| {
        let mut line = row![
            text(label).size(12).style(style::muted(palette)).width(84),
            text(value.clone()).size(13).width(Length::Fill),
        ]
        .spacing(space::S)
        .align_y(Alignment::Center);
        if copy {
            line = line.push(small_icon_button(
                Icon::Copy,
                "Copy",
                palette,
                Some(Message::Copy(value)),
            ));
        }
        line.into()
    });
    group(palette, "Details", rows.collect())
}

/// Every IPv6 address of the host, each across the whole panel with a word on what it is.
fn ipv6(palette: Palette, host: &Host) -> Option<Element<'_, Message>> {
    let items: Vec<_> = host
        .ipv6_addresses()
        .map(|address| {
            let line = row![
                text(address.to_string())
                    .size(12)
                    .font(style::MONO)
                    .wrapping(text::Wrapping::None)
                    .width(Length::Fill),
                small_icon_button(
                    Icon::Copy,
                    "Copy",
                    palette,
                    Some(Message::Copy(address.to_string())),
                ),
            ]
            .spacing(space::S)
            .align_y(Alignment::Center);
            column![
                line,
                text(ipv6_kind(address))
                    .size(11)
                    .style(style::muted(palette)),
            ]
            .into()
        })
        .collect();
    (!items.is_empty()).then(|| group(palette, "IPv6", items))
}

/// What an IPv6 address is for, in plain words.
fn ipv6_kind(address: std::net::Ipv6Addr) -> &'static str {
    match Ipv6Scope::of(address) {
        Ipv6Scope::LinkLocal => "Link-local · only on this cable or Wi-Fi",
        Ipv6Scope::UniqueLocal => "Private · stays inside your network",
        Ipv6Scope::Global => "Public · can be reached from the internet, if allowed",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PortState {
    Open,
    /// Open now, closed in the scan compared with.
    New,
    /// Open in the scan compared with, closed now.
    Closed,
}

/// The open ports and the ones that closed since the scan compared with, in port order.
fn port_rows(
    open: impl IntoIterator<Item = u16>,
    change: Option<&Change>,
) -> Vec<(u16, PortState)> {
    let (opened, closed): (&[u16], &[u16]) = match change {
        Some(Change::Ports { opened, closed }) => (opened, closed),
        _ => (&[], &[]),
    };
    let mut rows: Vec<(u16, PortState)> = open
        .into_iter()
        .map(|port| {
            let state = if opened.contains(&port) {
                PortState::New
            } else {
                PortState::Open
            };
            (port, state)
        })
        .chain(closed.iter().map(|&port| (port, PortState::Closed)))
        .collect();
    rows.sort_by_key(|&(port, _)| port);
    rows
}

/// A port and the service usually behind it, muted when it is not open now.
fn port_line<'a>(palette: Palette, port: u16, open: bool) -> iced::widget::Row<'a, Message> {
    let tone = if open { palette.text } else { palette.muted };
    row![
        text(port.to_string())
            .size(13)
            .font(style::MONO)
            .color(tone)
            .width(56),
        text(ports::service_name(port).unwrap_or(""))
            .size(13)
            .style(style::muted(palette)),
    ]
    .spacing(space::S)
    .align_y(Alignment::Center)
}

/// How the host was in the scan compared with, when it came, went or moved since.
fn before<'a>(app: &'a App, host: &Host) -> Option<Element<'a, Message>> {
    let palette = app.palette;
    let previous = app.results.previous.as_ref()?;
    let note = |line: String| -> Element<'a, Message> {
        text(line).size(12).style(style::muted(palette)).into()
    };
    let items = match app.results.changes.get(&host.ip)? {
        Change::New => vec![note("It was not there.".to_owned())],
        Change::Moved { from } => vec![note(format!("It was at {from}."))],
        Change::Gone => {
            let seen = app.results.before(host.ip)?;
            let ping = seen
                .ping
                .filter(|ping| ping.received > 0)
                .map(|ping| format!(" in {:.1} ms", ping.rtt_ms))
                .unwrap_or_default();
            let mut items = vec![note(if seen.ports.is_empty() {
                format!("It answered{ping}, with no open ports.")
            } else {
                format!("It answered{ping}, with these ports open:")
            })];
            items.extend(
                seen.ports
                    .iter()
                    .map(|&port| port_line(palette, port, false).into()),
            );
            items
        }
        Change::Ports { .. } => return None,
    };
    Some(group(
        palette,
        &format!("In the scan from {}", view::date(previous.taken)),
        items,
    ))
}

fn services<'a>(app: &'a App, host: &'a Host, rows: &[(u16, PortState)]) -> Element<'a, Message> {
    let palette = app.palette;
    let mut items: Vec<Element<'a, Message>> = Vec::new();
    for &(port, state) in rows {
        let mut line = port_line(palette, port, state != PortState::Closed);
        match state {
            PortState::Open => {}
            PortState::New => line = line.push(style::badge("New", palette.success)),
            PortState::Closed => line = line.push(style::badge("Closed", palette.danger)),
        }
        let mut entry = column![line].spacing(2);
        let service = host
            .open
            .iter()
            .find(|open| open.port == port)
            .and_then(|open| open.service.as_ref());
        if let Some(service) = service {
            for line in service_lines(service) {
                entry = entry.push(
                    row![text("").width(56), text(line).size(12).width(Length::Fill)]
                        .spacing(space::S),
                );
            }
            if let Some(tls) = tls_of(service) {
                let (note, tone) = expiry(palette, tls);
                entry = entry
                    .push(row![text("").width(56), style::badge(note, tone)].spacing(space::S));
            }
            if let Some((note, tone)) = exposure(palette, service) {
                entry = entry
                    .push(row![text("").width(56), style::badge(note, tone)].spacing(space::S));
            }
        }
        items.push(entry.into());
    }
    if !host.filtered.is_empty() {
        items.push(
            text(format!(
                "Filtered (no answer): {}",
                host.filtered
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(" ")
            ))
            .size(12)
            .style(style::muted(palette))
            .into(),
        );
    }
    let count = |wanted: PortState| rows.iter().filter(|(_, state)| *state == wanted).count();
    let mut title = "Open ports".to_owned();
    if let Some(previous) = &app.results.previous {
        let (new, closed) = (count(PortState::New), count(PortState::Closed));
        let mut parts = Vec::new();
        if new > 0 {
            parts.push(format!("{new} new"));
        }
        if closed > 0 {
            parts.push(format!("{closed} closed"));
        }
        if !parts.is_empty() {
            title = format!(
                "{title} · {} since {}",
                parts.join(", "),
                view::date(previous.taken)
            );
        }
    }
    group(palette, &title, items)
}

fn service_lines(service: &Service) -> Vec<String> {
    match service {
        Service::Http(http) => {
            let mut lines = Vec::new();
            if let Some(title) = &http.title {
                lines.push(format!("“{title}”"));
            }
            let mut status = format!("HTTP {}", http.status);
            if let Some(server) = &http.server {
                status = format!("{status} · {server}");
            }
            lines.push(status);
            if let Some(tls) = &http.tls {
                lines.push(certificate(tls));
            }
            lines
        }
        Service::Tls(tls) => vec![certificate(tls)],
        Service::Ssh { version } => vec![version.clone()],
        Service::Banner { text } => vec![text.clone()],
        Service::Ipp(ipp) => printer_lines(ipp),
        Service::Rtsp(rtsp) => stream_lines(rtsp),
        Service::Smb(smb) => share_lines(smb),
        Service::Rdp(rdp) => {
            let mut lines = vec![format!("RDP · {}", rdp.security_label())];
            lines.extend(rdp.certificate.as_ref().map(certificate));
            lines
        }
        Service::Vnc(vnc) => desktop_lines(vnc),
    }
}

fn printer_lines(ipp: &Ipp) -> Vec<String> {
    let mut lines = Vec::new();
    lines.extend(ipp.name.as_ref().map(|name| format!("“{name}”")));
    lines.extend(ipp.make_and_model.clone());
    lines.extend(
        ipp.location
            .as_ref()
            .map(|place| format!("Location: {place}")),
    );
    match &ipp.state {
        Some(state) => lines.push(format!("IPP printer, {state}")),
        None if lines.is_empty() => lines.push("IPP printer".to_owned()),
        None => {}
    }
    lines
}

fn stream_lines(rtsp: &Rtsp) -> Vec<String> {
    let mut status = format!("RTSP {}", rtsp.status);
    if let Some(server) = &rtsp.server {
        status = format!("{status} · {server}");
    }
    let mut lines = vec![status];
    lines.extend(
        rtsp.realm
            .as_ref()
            .map(|realm| format!("Login for “{realm}”")),
    );
    lines.extend(
        rtsp.stream
            .as_ref()
            .map(|stream| format!("Stream “{stream}”")),
    );
    lines
}

fn share_lines(smb: &Smb) -> Vec<String> {
    let signing = if smb.signing_required {
        "signing required"
    } else {
        "signing optional"
    };
    let mut lines = vec![format!("SMB {} · {signing}", smb.dialect)];
    match (&smb.computer, &smb.domain) {
        (Some(computer), Some(domain)) => lines.push(format!("{computer} in {domain}")),
        (Some(name), None) | (None, Some(name)) => lines.push(name.clone()),
        (None, None) => {}
    }
    if let Some(dns) = &smb.dns_name
        && smb
            .computer
            .as_ref()
            .is_none_or(|computer| !dns.eq_ignore_ascii_case(computer))
    {
        lines.push(dns.clone());
    }
    lines.extend(
        smb.windows
            .as_ref()
            .map(|version| format!("Windows {version}")),
    );
    lines
}

fn desktop_lines(vnc: &Vnc) -> Vec<String> {
    let names = vnc.security_names();
    let access = if names.is_empty() {
        "turns connections away".to_owned()
    } else {
        names.join(", ")
    };
    vec![format!("VNC {} · {access}", vnc.version)]
}

fn tls_of(service: &Service) -> Option<&Tls> {
    match service {
        Service::Http(http) => http.tls.as_ref(),
        Service::Tls(tls) => Some(tls),
        Service::Rdp(rdp) => rdp.certificate.as_ref(),
        _ => None,
    }
}

/// A warning for a desktop that anyone on the network can reach.
fn exposure(palette: Palette, service: &Service) -> Option<(&'static str, iced::Color)> {
    match service {
        Service::Vnc(vnc) if vnc.open() => Some(("No password", palette.danger)),
        Service::Rdp(rdp) if rdp.security == RdpSecurity::Standard => {
            Some(("No TLS", palette.warning))
        }
        _ => None,
    }
}

fn certificate(tls: &Tls) -> String {
    let issuer = if tls.self_signed {
        "self-signed".to_owned()
    } else {
        format!("by {}", tls.issuer)
    };
    format!("Certificate for {} {issuer}", tls.subject)
}

fn expiry(palette: Palette, tls: &Tls) -> (String, iced::Color) {
    let now = jiff::Timestamp::now().as_second();
    let days = (tls.not_after - now) / 86_400;
    let until = view::date(tls.not_after);
    match days {
        ..0 => (format!("Expired {until}"), palette.danger),
        0..30 => (format!("Expires {until}"), palette.warning),
        _ => (format!("Valid until {until}"), palette.success),
    }
}

fn group<'a>(
    palette: Palette,
    title: &str,
    items: Vec<Element<'a, Message>>,
) -> Element<'a, Message> {
    column![
        rule::horizontal(1).style(move |_| rule::Style {
            color: palette.border,
            radius: 0.0.into(),
            fill_mode: rule::FillMode::Full,
            snap: true,
        }),
        text(title.to_uppercase())
            .size(11)
            .style(style::muted(palette)),
        column(items).spacing(space::S),
    ]
    .spacing(space::S)
    .into()
}

fn live_ping(palette: Palette, live: Option<&LivePing>) -> Element<'_, Message> {
    let mut items: Vec<Element<'_, Message>> = vec![
        row![
            text(match live {
                Some(live) => summary(live),
                None => "Ping once a second to watch how the connection holds.".to_owned(),
            })
            .size(12)
            .style(style::muted(palette))
            .width(Length::Fill),
            secondary_button(
                if live.is_some() { "Stop" } else { "Start" },
                palette,
                Message::ToggleLivePing,
            ),
        ]
        .spacing(space::S)
        .align_y(Alignment::Center)
        .into(),
    ];
    if let Some(live) = live {
        items.push(
            Canvas::new(Sparkline {
                samples: live.samples.iter().copied().collect(),
                palette,
            })
            .width(Length::Fill)
            .height(SPARK_HEIGHT)
            .into(),
        );
    }
    group(palette, "Live ping", items)
}

fn summary(live: &LivePing) -> String {
    let answered: Vec<f32> = live.samples.iter().flatten().copied().collect();
    let lost = live.samples.len() - answered.len();
    match answered.last() {
        None if live.samples.is_empty() => "Waiting for the first answer…".to_owned(),
        None => format!("No answer to {lost} pings"),
        Some(last) => {
            #[allow(clippy::cast_precision_loss)]
            let average = answered.iter().sum::<f32>() / answered.len() as f32;
            format!("{last:.1} ms now · {average:.1} ms on average · {lost} lost")
        }
    }
}

/// Round trip times over the last minute; lost pings are red ticks.
#[derive(Debug)]
struct Sparkline {
    samples: Vec<Option<f32>>,
    palette: Palette,
}

impl<Message> canvas::Program<Message> for Sparkline {
    type State = ();

    fn draw(
        &self,
        _state: &(),
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let highest = self
            .samples
            .iter()
            .flatten()
            .copied()
            .fold(1.0_f32, f32::max);
        #[allow(clippy::cast_precision_loss)]
        let step = bounds.width / (super::LIVE_PING_SAMPLES - 1) as f32;
        let y = |rtt: f32| bounds.height - 4.0 - (rtt / highest) * (bounds.height - 8.0);
        let mut line = canvas::path::Builder::new();
        let mut drawing = false;
        for (index, sample) in self.samples.iter().enumerate() {
            #[allow(clippy::cast_precision_loss)]
            let x = index as f32 * step;
            if let Some(rtt) = sample {
                let point = Point::new(x, y(*rtt));
                if drawing {
                    line.line_to(point);
                } else {
                    line.move_to(point);
                    drawing = true;
                }
            } else {
                drawing = false;
                frame.stroke(
                    &Path::line(
                        Point::new(x, bounds.height - 10.0),
                        Point::new(x, bounds.height),
                    ),
                    Stroke::default()
                        .with_color(self.palette.danger)
                        .with_width(2.0),
                );
            }
        }
        frame.stroke(
            &line.build(),
            Stroke::default().with_color(GLOW).with_width(1.5),
        );
        vec![frame.into_geometry()]
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn ipv6_addresses_say_what_they_are_for() {
        let kind = |text: &str| ipv6_kind(text.parse().unwrap());
        assert!(kind("fe80::1").starts_with("Link-local"));
        assert!(kind("fd00::1").starts_with("Private"));
        assert!(kind("2001:db8::1").starts_with("Public"));
    }

    #[test]
    fn live_ping_summaries_read_well() {
        let mut live = LivePing {
            ip: Ipv4Addr::LOCALHOST.into(),
            samples: VecDeque::new(),
        };
        assert_eq!(summary(&live), "Waiting for the first answer…");
        live.samples.extend([None, None]);
        assert_eq!(summary(&live), "No answer to 2 pings");
        live.samples.extend([Some(2.0), Some(4.0)]);
        assert_eq!(summary(&live), "4.0 ms now · 3.0 ms on average · 2 lost");
    }

    #[test]
    fn opened_and_closed_ports_are_listed_in_port_order() {
        let change = Change::Ports {
            opened: vec![443],
            closed: vec![22, 8080],
        };
        assert_eq!(
            port_rows([80, 443], Some(&change)),
            [
                (22, PortState::Closed),
                (80, PortState::Open),
                (443, PortState::New),
                (8080, PortState::Closed),
            ]
        );
        assert_eq!(port_rows([80], None), [(80, PortState::Open)]);
        assert!(port_rows([], Some(&Change::Gone)).is_empty());
    }

    #[test]
    fn printers_and_shares_get_readable_lines() {
        let ipp = Ipp {
            make_and_model: Some("HP LaserJet M404".to_owned()),
            name: Some("Office".to_owned()),
            location: None,
            state: Some("idle".to_owned()),
        };
        assert_eq!(
            printer_lines(&ipp),
            ["“Office”", "HP LaserJet M404", "IPP printer, idle"]
        );
        assert_eq!(printer_lines(&Ipp::default()), ["IPP printer"]);
        let smb = Smb {
            dialect: "3.1.1".to_owned(),
            signing_required: true,
            computer: Some("DESK".to_owned()),
            domain: Some("WORKGROUP".to_owned()),
            dns_name: Some("desk".to_owned()),
            windows: Some("10.0 build 22631".to_owned()),
        };
        assert_eq!(
            share_lines(&smb),
            [
                "SMB 3.1.1 · signing required",
                "DESK in WORKGROUP",
                "Windows 10.0 build 22631"
            ]
        );
    }

    #[test]
    fn open_desktops_are_flagged() {
        let open = Service::Vnc(Vnc {
            version: "3.8".to_owned(),
            security: vec![1],
        });
        assert_eq!(
            exposure(Palette::DARK, &open),
            Some(("No password", Palette::DARK.danger))
        );
        let locked = Vnc {
            version: "3.8".to_owned(),
            security: vec![],
        };
        assert_eq!(desktop_lines(&locked), ["VNC 3.8 · turns connections away"]);
        assert_eq!(exposure(Palette::DARK, &Service::Vnc(locked)), None);
        let rtsp = Rtsp {
            status: 401,
            server: Some("Hikvision-Webs".to_owned()),
            realm: Some("IP Camera(C6214)".to_owned()),
            stream: None,
        };
        assert_eq!(
            stream_lines(&rtsp),
            ["RTSP 401 · Hikvision-Webs", "Login for “IP Camera(C6214)”"]
        );
    }

    #[test]
    fn certificates_tell_who_signed_them_and_when_they_end() {
        let tls = Tls {
            subject: "nas".to_owned(),
            issuer: "nas".to_owned(),
            names: vec![],
            not_after: 0,
            self_signed: true,
        };
        assert_eq!(certificate(&tls), "Certificate for nas self-signed");
        let (note, tone) = expiry(Palette::DARK, &tls);
        assert!(note.starts_with("Expired"));
        assert_eq!(tone, Palette::DARK.danger);
    }
}
