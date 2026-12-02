//! The results table. Only the rows in view are built, so a /16 scrolls as smoothly as a /24.

use hotaru_scan::Host;
use hotaru_scan::device::{self, Kind};
use hotaru_scan::history::Change;
use hotaru_ui::icon::Icon;
use hotaru_ui::widget::primary_button;
use hotaru_ui::{GLOW, Palette, radius, space};
use iced::widget::space as spacer;
use iced::widget::{button, center, column, container, row, scrollable, svg, text, tooltip};
use iced::{Alignment, Background, Border, Color, Element, Length, Padding};

use super::scan::SortKey;
use super::{App, Message, style};
use crate::storage::settings::{Column, Filter};

pub const ROW: f32 = 34.0;
/// Rows built beyond the visible ones, so fast scrolling shows no gaps.
const OVERSCAN: usize = 6;
const STATUS: f32 = 14.0;
const KIND: f32 = 22.0;
/// Wide enough for any IPv4 address.
const ADDRESS: f32 = 124.0;
/// Per character of an IPv6 address, in the monospaced font.
const ADDRESS_CHAR: f32 = 8.3;
const IPV6_BADGE: f32 = 44.0;
const SCROLLBAR: f32 = 10.0;

pub fn view(app: &App) -> Element<'_, Message> {
    let palette = app.palette;
    let rows = app.rows();
    let address = address_width(app, &rows);
    let body: Element<'_, Message> = if rows.is_empty() {
        empty(app)
    } else {
        let (offset, height) = app.scroll;
        let (first, last) = visible(offset, height, rows.len());
        let mut list = column![spacer().height(gap(first))];
        for (index, ip) in rows.iter().enumerate().take(last).skip(first) {
            if let Some(host) = app.results.hosts.get(ip) {
                list = list.push(row_view(app, host, index, address));
            }
        }
        list = list.push(spacer().height(gap(rows.len() - last)));
        scrollable(list.padding([0.0, space::S]))
            .direction(scrollable::Direction::Vertical(
                scrollable::Scrollbar::new()
                    .width(SCROLLBAR)
                    .scroller_width(SCROLLBAR)
                    .spacing(0.0),
            ))
            .on_scroll(Message::Scrolled)
            .height(Length::Fill)
            .into()
    };
    let gutter = if overflows(rows.len(), app.scroll.1) {
        SCROLLBAR
    } else {
        0.0
    };
    container(column![header(app, address, gutter), body].spacing(space::XS))
        .padding([space::XS, 0.0])
        .width(Length::Fill)
        .height(Length::Fill)
        .style(style::panel(palette))
        .into()
}

/// The first and one past the last row to build for a viewport.
fn visible(offset: f32, height: f32, count: usize) -> (usize, usize) {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let first = (offset.max(0.0) / ROW).floor() as usize;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let shown = (height.max(ROW) / ROW).ceil() as usize;
    // An offset left over from a longer list still shows the last rows.
    let first = first.min(count.saturating_sub(shown));
    let start = first.saturating_sub(OVERSCAN);
    let end = first
        .saturating_add(shown)
        .saturating_add(OVERSCAN)
        .min(count);
    (start, end)
}

#[allow(clippy::cast_precision_loss)]
fn gap(rows: usize) -> f32 {
    rows as f32 * ROW
}

/// Whether the rows are taller than the viewport, so the scrollbar takes its place beside them.
fn overflows(count: usize, height: f32) -> bool {
    gap(count) > height
}

/// The address column grows only for the IPv6 addresses and badges it shows.
#[allow(clippy::cast_precision_loss)]
fn address_width(app: &App, rows: &[std::net::IpAddr]) -> f32 {
    rows.iter()
        .filter_map(|ip| app.results.hosts.get(ip))
        .map(|host| match host.ip {
            std::net::IpAddr::V4(_) if host.ipv6.is_empty() => ADDRESS,
            std::net::IpAddr::V4(_) => ADDRESS + IPV6_BADGE,
            std::net::IpAddr::V6(ip) => ip.to_string().len() as f32 * ADDRESS_CHAR,
        })
        .fold(ADDRESS, f32::max)
}

/// The column titles, with room on the right for the scrollbar when the rows have one.
fn header(app: &App, address: f32, gutter: f32) -> Element<'_, Message> {
    let palette = app.palette;
    let sortable = |label: &'static str, key: Option<SortKey>, width: Length| {
        let mut content = row![text(label).size(12).wrapping(text::Wrapping::None)]
            .spacing(space::XS)
            .align_y(Alignment::Center);
        if let Some(key) = key
            && app.sort.key == key
        {
            let arrow = if app.sort.ascending {
                Icon::SortUp
            } else {
                Icon::SortDown
            };
            content = content.push(style::icon(arrow, 12.0, palette.muted));
        }
        let cell = button(content)
            .padding([space::XS, 0.0])
            .width(width)
            .on_press_maybe(key.map(Message::SortBy))
            .style(move |_, status| button::Style {
                text_color: if status == button::Status::Hovered && key.is_some() {
                    palette.text
                } else {
                    palette.muted
                },
                ..button::Style::default()
            });
        Element::from(cell)
    };
    let mut cells = row![
        spacer().width(STATUS + KIND + space::S * 2.0),
        sortable("Address", Some(SortKey::Ip), Length::Fixed(address)),
    ]
    .spacing(space::S)
    .align_y(Alignment::Center);
    for column in &columns(app) {
        cells = cells.push(sortable(
            column.label(),
            sort_key(*column),
            width_of(*column),
        ));
    }
    container(cells)
        .padding(Padding {
            left: space::S * 2.0,
            right: space::S * 2.0 + gutter,
            ..Padding::ZERO
        })
        .width(Length::Fill)
        .into()
}

/// The columns to show. While the detail panel is open it shows the hardware address, names
/// and services, so the table leaves them out to keep the rest readable.
fn columns(app: &App) -> Vec<Column> {
    let detailed = app.selected.is_some();
    app.settings
        .columns
        .iter()
        .copied()
        .filter(|column| {
            !detailed
                || !matches!(
                    column,
                    Column::Mac | Column::Services | Column::Hostname | Column::Model | Column::Ttl
                )
        })
        .collect()
}

fn width_of(column: Column) -> Length {
    column
        .fixed()
        .map_or(Length::FillPortion(column.portion()), Length::Fixed)
}

fn sort_key(column: Column) -> Option<SortKey> {
    match column {
        Column::Name => Some(SortKey::Name),
        Column::Vendor => Some(SortKey::Vendor),
        Column::Mac => Some(SortKey::Mac),
        Column::Ping => Some(SortKey::Ping),
        Column::Ports => Some(SortKey::Ports),
        _ => None,
    }
}

fn row_view<'a>(app: &'a App, host: &'a Host, index: usize, address: f32) -> Element<'a, Message> {
    let palette = app.palette;
    let change = app.results.changes.get(&host.ip);
    let gone = change == Some(&Change::Gone);
    let tone = if host.alive {
        palette.text
    } else {
        palette.muted
    };
    let kind = device::classify(host, &app.known);
    let dot_color = match (host.alive, gone) {
        (true, _) => GLOW,
        (false, true) => palette.danger,
        (false, false) => palette.muted.scale_alpha(0.4),
    };
    let dot = container(spacer().width(8).height(8)).style(move |_| container::Style {
        background: Some(Background::Color(dot_color)),
        border: Border {
            radius: radius::PILL.into(),
            ..Border::default()
        },
        shadow: if host.alive {
            iced::Shadow {
                color: GLOW.scale_alpha(0.6),
                offset: iced::Vector::ZERO,
                blur_radius: 6.0,
            }
        } else {
            iced::Shadow::default()
        },
        ..container::Style::default()
    });
    let mut cells = row![
        container(dot).width(STATUS).center_x(STATUS),
        container(style::icon(style::kind_icon(kind), 16.0, tone)).width(KIND),
        address_cell(palette, host, tone, address),
    ]
    .spacing(space::S)
    .align_y(Alignment::Center);
    for column in &columns(app) {
        let width = width_of(*column);
        cells = cells.push(match column {
            Column::Name => name_cell(app, host, change, kind, width),
            Column::Mac => cell(
                host.mac.map(|mac| mac.to_string()).unwrap_or_default(),
                palette.muted,
                width,
                true,
            ),
            Column::Vendor => cell(host.vendor.clone().unwrap_or_default(), tone, width, false),
            Column::Kind => cell(
                if kind == Kind::Unknown {
                    String::new()
                } else {
                    kind.label().to_owned()
                },
                tone,
                width,
                false,
            ),
            Column::Ping => cell(ping(host), ping_color(palette, host), width, false),
            Column::Ttl => cell(
                host.ping
                    .and_then(|ping| ping.ttl)
                    .map(|ttl| ttl.to_string())
                    .unwrap_or_default(),
                tone,
                width,
                false,
            ),
            Column::Ports => ports_cell(palette, host, change, tone, width),
            Column::Services => cell(
                host.open
                    .iter()
                    .find_map(|open| {
                        open.service
                            .as_ref()
                            .map(hotaru_scan::host::Service::summary)
                    })
                    .unwrap_or_default(),
                palette.muted,
                width,
                false,
            ),
            Column::Hostname => cell(
                host.hostname.clone().unwrap_or_default(),
                tone,
                width,
                false,
            ),
            Column::Model => cell(host.model().unwrap_or_default(), tone, width, false),
        });
    }
    let selected = app.selected == Some(host.ip);
    button(container(cells).center_y(Length::Fill))
        .padding([0.0, space::S])
        .height(ROW)
        .width(Length::Fill)
        .on_press(Message::Select(host.ip))
        .style(style::row(palette, selected, index % 2 == 1))
        .into()
}

/// The address, with a badge listing the device's IPv6 addresses when it has them too.
fn address_cell(palette: Palette, host: &Host, tone: Color, width: f32) -> Element<'_, Message> {
    let mut content = row![label(host.ip.to_string(), tone, true)]
        .spacing(space::XS)
        .align_y(Alignment::Center);
    if host.ip.is_ipv4() && !host.ipv6.is_empty() {
        let addresses = host
            .ipv6
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        content = content.push(tooltip(
            style::badge("IPv6", palette.muted),
            container(text(addresses).size(12).font(style::MONO))
                .padding([space::XS, space::S])
                .style(style::card(palette)),
            tooltip::Position::Bottom,
        ));
    }
    container(content).width(width).clip(true).into()
}

fn name_cell<'a>(
    app: &'a App,
    host: &'a Host,
    change: Option<&Change>,
    kind: Kind,
    width: Length,
) -> Element<'a, Message> {
    let palette = app.palette;
    let label = app.inventory.label(host.ip, host.mac);
    let named = label.or(host.name());
    let name = named.map_or_else(
        || match kind {
            Kind::Unknown => String::new(),
            kind => kind.label().to_owned(),
        },
        str::to_owned,
    );
    let color = if host.alive && named.is_some() {
        palette.text
    } else {
        palette.muted
    };
    let mut content = row![
        text(name)
            .size(13)
            .color(color)
            .wrapping(text::Wrapping::None)
    ]
    .spacing(space::XS)
    .align_y(Alignment::Center);
    if let Some(change) = change {
        let (label, tone) = change_badge(palette, change);
        let badge = style::badge(label, tone);
        content = content.push(match port_change(change) {
            Some(note) => tooltip(
                badge,
                container(text(note).size(12))
                    .padding([space::XS, space::S])
                    .style(style::card(palette)),
                tooltip::Position::Bottom,
            )
            .into(),
            None => badge,
        });
    }
    container(content).width(width).clip(true).into()
}

/// Which ports opened and closed, like "Opened 443 · Closed 22".
pub fn port_change(change: &Change) -> Option<String> {
    let Change::Ports { opened, closed } = change else {
        return None;
    };
    let list = |verb: &str, ports: &[u16]| {
        (!ports.is_empty()).then(|| {
            let ports: Vec<String> = ports.iter().map(u16::to_string).collect();
            format!("{verb} {}", ports.join(" "))
        })
    };
    let parts: Vec<String> = [list("Opened", opened), list("Closed", closed)]
        .into_iter()
        .flatten()
        .collect();
    Some(parts.join(" · "))
}

pub fn change_badge(palette: Palette, change: &Change) -> (&'static str, Color) {
    match change {
        Change::New => ("New", palette.success),
        Change::Gone => ("Gone", palette.danger),
        Change::Moved { .. } => ("Moved", palette.warning),
        Change::Ports { .. } => ("Ports", palette.warning),
    }
}

fn cell<'a>(value: String, color: Color, width: Length, mono: bool) -> Element<'a, Message> {
    container(label(value, color, mono))
        .width(width)
        .clip(true)
        .into()
}

/// The text of a cell, on one line.
fn label<'a>(value: String, color: Color, mono: bool) -> iced::widget::Text<'a> {
    let label = text(value)
        .size(13)
        .color(color)
        .wrapping(text::Wrapping::None);
    if mono { label.font(style::MONO) } else { label }
}

fn ping(host: &Host) -> String {
    match host.ping {
        Some(ping) if ping.received > 0 && ping.received < ping.sent => {
            format!("{:.1} ms · {:.0}% lost", ping.rtt_ms, ping.loss() * 100.0)
        }
        Some(ping) if ping.received > 0 => format!("{:.1} ms", ping.rtt_ms),
        Some(_) if host.alive => "no ping".to_owned(),
        _ => String::new(),
    }
}

fn ping_color(palette: Palette, host: &Host) -> Color {
    match host.ping {
        Some(ping) if ping.received > 0 && ping.rtt_ms >= 100.0 => palette.warning,
        Some(ping) if ping.received > 0 => palette.text,
        _ => palette.muted,
    }
}

/// The first few open ports, and the rest.
fn shown_ports(host: &Host) -> (Vec<u16>, Vec<u16>) {
    const SHOWN: usize = 5;
    (
        host.open_ports().take(SHOWN).collect(),
        host.open_ports().skip(SHOWN).collect(),
    )
}

/// The first few open ports, the ones opened since the scan compared with in green.
fn ports_cell<'a>(
    palette: Palette,
    host: &Host,
    change: Option<&Change>,
    tone: Color,
    width: Length,
) -> Element<'a, Message> {
    let opened: &[u16] = match change {
        Some(Change::Ports { opened, .. }) => opened,
        _ => &[],
    };
    let port = |label: String, color: Color| {
        text(label)
            .size(13)
            .color(color)
            .font(style::MONO)
            .wrapping(text::Wrapping::None)
            .into()
    };
    let (shown, hidden) = shown_ports(host);
    let mut ports: Vec<Element<'a, Message>> = shown
        .into_iter()
        .map(|number| {
            let color = if opened.contains(&number) {
                palette.success
            } else {
                tone
            };
            port(number.to_string(), color)
        })
        .collect();
    if !hidden.is_empty() {
        let tone = if hidden.iter().any(|number| opened.contains(number)) {
            palette.success
        } else {
            palette.muted
        };
        let list = hidden
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        ports.push(
            tooltip(
                style::badge(format!("+{} more", hidden.len()), tone),
                container(text(list).size(12).font(style::MONO))
                    .padding([space::XS, space::S])
                    .max_width(220)
                    .style(style::card(palette)),
                tooltip::Position::Bottom,
            )
            .into(),
        );
    }
    container(row(ports).spacing(space::S).align_y(Alignment::Center))
        .width(width)
        .clip(true)
        .into()
}

fn empty(app: &App) -> Element<'_, Message> {
    let palette = app.palette;
    let results = &app.results;
    let (title, detail): (String, String) = if results.running {
        (
            "Looking for fireflies…".to_owned(),
            "Hosts appear here as they answer.".to_owned(),
        )
    } else if results.hosts.is_empty() {
        (
            "Find the devices on your network".to_owned(),
            "Hotaru pings every address in the range, then asks each device that answers \
             who it is and what it runs."
                .to_owned(),
        )
    } else {
        (
            "Nothing matches".to_owned(),
            "No host fits this filter or search.".to_owned(),
        )
    };
    let mut content = column![
        svg(style::logo()).width(88).height(88),
        text(title).size(20),
        text(detail)
            .size(13)
            .style(style::muted(palette))
            .align_x(Alignment::Center)
            .width(420),
    ]
    .spacing(space::M)
    .align_x(Alignment::Center);
    if !results.running && results.hosts.is_empty() {
        content = content.push(primary_button(Icon::Scan, "Scan", palette, Message::Scan));
        content = content.push(text("or press F5").size(12).style(style::muted(palette)));
    } else if !results.running {
        content = content.push(hotaru_ui::widget::secondary_button(
            "Show all",
            palette,
            Message::Filter(Filter::All),
        ));
    }
    center(content).into()
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn only_rows_in_view_are_built() {
        assert_eq!(visible(0.0, 340.0, 1000), (0, 16));
        assert_eq!(visible(3400.0, 340.0, 1000), (94, 116));
        assert_eq!(visible(0.0, 340.0, 3), (0, 3));
        assert_eq!(visible(99_999.0, 340.0, 10), (0, 10));
        assert_eq!(visible(99_999.0, 340.0, 100), (84, 100));
        assert_eq!(visible(f32::MAX, 340.0, 100), (84, 100));
        assert!((gap(3) - 102.0).abs() < f32::EPSILON);
    }

    #[test]
    fn the_header_leaves_room_only_for_a_scrollbar_that_is_shown() {
        assert!(!overflows(10, 340.0));
        assert!(overflows(11, 340.0));
        assert!(!overflows(0, 0.0));
    }

    #[test]
    fn long_port_lists_are_cut() {
        let mut host = Host::new(Ipv4Addr::LOCALHOST);
        host.apply(hotaru_scan::HostPatch::Ports {
            open: vec![21, 22, 80, 139, 443, 445, 5000],
            filtered: vec![],
        });
        assert_eq!(
            shown_ports(&host),
            (vec![21, 22, 80, 139, 443], vec![445, 5000])
        );
    }

    #[test]
    fn port_changes_read_well() {
        let change = |opened: Vec<u16>, closed: Vec<u16>| Change::Ports { opened, closed };
        assert_eq!(
            port_change(&change(vec![443], vec![22, 80])).as_deref(),
            Some("Opened 443 · Closed 22 80")
        );
        assert_eq!(
            port_change(&change(vec![], vec![22])).as_deref(),
            Some("Closed 22")
        );
        assert_eq!(port_change(&Change::Gone), None);
    }

    #[test]
    fn no_ping_is_told_only_when_pings_went_unanswered() {
        let mut host = Host::new(Ipv4Addr::LOCALHOST);
        host.alive = true;
        assert_eq!(ping(&host), "");
        host.apply(hotaru_scan::HostPatch::Ping(hotaru_scan::host::Ping {
            sent: 2,
            ..Default::default()
        }));
        assert_eq!(ping(&host), "no ping");
    }
}
