//! How a scan looks for hosts: a popover by the Scan button and a line of chips under the header
//! that shows the choices and turns the extras on and off.

use hotaru_scan::probe::Method;
use hotaru_ui::icon::Icon;
use hotaru_ui::widget::{icon_button, secondary_button};
use hotaru_ui::{radius, space};
use iced::widget::space as spacer;
use iced::widget::{button, column, container, row, text};
use iced::{Alignment, Background, Border, Element, Length};

use super::cards::{Setting, choice, field, heading, switch};
use super::{App, Message, style};

const WIDTH: f32 = 360.0;
const COUNTS: [u8; 4] = [1, 2, 3, 4];
const PING_TIMEOUTS: [u32; 5] = [250, 500, 1000, 2000, 3000];
const PORT_TIMEOUTS: [u32; 5] = [800, 1500, 3000, 5000, 10000];
const CONCURRENCY: [usize; 5] = [32, 64, 128, 256, 512];

pub fn popover(app: &App) -> Element<'_, Message> {
    let palette = app.palette;
    let scan = &app.settings.scan;
    let title = row![
        text("Scan options").size(16).width(Length::Fill),
        icon_button(
            Icon::Close,
            "Close",
            palette,
            false,
            Some(Message::ScanOptions(false))
        ),
    ]
    .align_y(Alignment::Center);
    let finding = column![
        heading(app, "Finding hosts"),
        field(
            "How to look",
            choice(&Method::ALL, scan.method, Setting::Method)
        ),
        field(
            "Pings per host",
            choice(&COUNTS, scan.ping_count, Setting::PingCount)
        ),
        field(
            "Wait for a ping (ms)",
            choice(&PING_TIMEOUTS, scan.ping_timeout_ms, Setting::PingTimeout)
        ),
        field(
            "Wait for a port (ms)",
            choice(&PORT_TIMEOUTS, scan.port_timeout_ms, Setting::PortTimeout)
        ),
        field(
            "Hosts at once",
            choice(&CONCURRENCY, scan.concurrency, Setting::Concurrency)
        ),
        switch(
            "Also find IPv6 devices on the networks you scan",
            scan.ipv6,
            Setting::Ipv6
        ),
    ]
    .spacing(space::S);
    let learning = column![
        heading(app, "Learning more"),
        switch("Look up DNS names", scan.resolve_names, Setting::Names),
        switch(
            "Listen for names (mDNS, UPnP, NetBIOS)",
            scan.discovery,
            Setting::Discovery
        ),
        switch(
            "Read what runs on open ports (web titles, certificates, SSH)",
            scan.services,
            Setting::Services
        ),
    ]
    .spacing(space::S);
    let note: Element<'_, Message> = if app.results.running {
        text("Changes apply to the next scan.")
            .size(12)
            .style(style::muted(palette))
            .into()
    } else {
        spacer().width(Length::Fill).into()
    };
    let footer = row![
        container(note).width(Length::Fill),
        secondary_button(
            "Reset to defaults",
            palette,
            Message::Setting(Setting::ResetScan)
        ),
    ]
    .align_y(Alignment::Center);
    container(
        column![title, finding, learning, footer]
            .spacing(space::L)
            .width(Length::Fill),
    )
    .padding(space::L)
    .width(WIDTH)
    .style(style::card(palette))
    .into()
}

pub fn summary(app: &App) -> Element<'_, Message> {
    let scan = &app.settings.scan;
    let open = Message::ScanOptions(!app.scan_options);
    let timing = format!(
        "{} · ping {} · port {} · {} at once",
        pings(scan.ping_count),
        duration(scan.ping_timeout_ms),
        duration(scan.port_timeout_ms),
        scan.concurrency,
    );
    row![
        chip(app, None, scan.method.to_string(), open.clone()),
        toggle(app, "DNS names", scan.resolve_names, Setting::Names),
        toggle(
            app,
            "mDNS, UPnP, NetBIOS",
            scan.discovery,
            Setting::Discovery
        ),
        toggle(app, "Services", scan.services, Setting::Services),
        toggle(app, "IPv6", scan.ipv6, Setting::Ipv6),
        chip(app, None, timing, open),
    ]
    .spacing(space::XS)
    .align_y(Alignment::Center)
    .into()
}

fn toggle<'a>(
    app: &App,
    label: &str,
    on: bool,
    change: fn(bool) -> Setting,
) -> Element<'a, Message> {
    chip(
        app,
        Some(on),
        label.to_owned(),
        Message::Setting(change(!on)),
    )
}

/// A small chip; `on` marks a switch, which shows a check while on.
fn chip<'a>(app: &App, on: Option<bool>, label: String, press: Message) -> Element<'a, Message> {
    let palette = app.palette;
    let lit = on.unwrap_or(true);
    let tone = if lit { palette.text } else { palette.muted };
    let mut content = row![].spacing(space::XS).align_y(Alignment::Center);
    if let Some(on) = on {
        let glyph = if on { Icon::Done } else { Icon::Dead };
        content = content.push(style::icon(glyph, 12.0, tone));
    }
    content = content.push(text(label).size(12).wrapping(text::Wrapping::None));
    button(content)
        .padding([2.0, space::S])
        .on_press(press)
        .style(move |_, status| button::Style {
            background: match status {
                button::Status::Hovered | button::Status::Pressed => {
                    Some(Background::Color(palette.surface[2]))
                }
                _ if lit => Some(Background::Color(palette.surface[1])),
                _ => None,
            },
            text_color: tone,
            border: Border {
                color: palette.border,
                width: if lit { 0.0 } else { 1.0 },
                radius: radius::PILL.into(),
            },
            ..button::Style::default()
        })
        .into()
}

fn pings(count: u8) -> String {
    if count == 1 {
        "1 ping".to_owned()
    } else {
        format!("{count} pings")
    }
}

fn duration(ms: u32) -> String {
    if ms >= 1000 && ms.is_multiple_of(100) {
        format!("{} s", f64::from(ms) / 1000.0)
    } else {
        format!("{ms} ms")
    }
}

#[cfg(test)]
mod tests {
    use iced::keyboard::{Key, Modifiers, key::Named};

    use super::super::Card;
    use super::*;

    #[test]
    fn timing_reads_short() {
        assert_eq!(pings(1), "1 ping");
        assert_eq!(pings(3), "3 pings");
        assert_eq!(duration(800), "800 ms");
        assert_eq!(duration(1000), "1 s");
        assert_eq!(duration(1500), "1.5 s");
    }

    #[test]
    fn escape_closes_the_popover_and_keeps_the_selection() {
        let (mut app, _) = App::new();
        app.card = None;
        app.selected = Some(std::net::IpAddr::from([192, 168, 1, 1]));
        let _ = app.update(Message::ScanOptions(true));
        assert!(app.scan_options);
        let _ = app.update(Message::Key(
            Key::Named(Named::Escape),
            Modifiers::default(),
        ));
        assert!(!app.scan_options);
        assert!(app.selected.is_some());
    }

    #[test]
    fn a_card_closes_the_popover() {
        let (mut app, _) = App::new();
        app.card = None;
        let _ = app.update(Message::ScanOptions(true));
        let _ = app.update(Message::Show(Card::About));
        assert!(!app.scan_options);
        assert_eq!(app.card, Some(Card::About));
    }

    #[test]
    fn chips_flip_their_switch() {
        let (mut app, _) = App::new();
        let before = app.settings.scan.resolve_names;
        let _ = app.update(Message::Setting(Setting::Names(!before)));
        assert_eq!(app.settings.scan.resolve_names, !before);
    }
}
