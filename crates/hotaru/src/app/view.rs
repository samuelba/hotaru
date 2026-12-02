//! The window's layout: header, sidebar, results, details and status bar, with dialogs and
//! notes on top.

use hotaru_scan::export::Format;
use hotaru_ui::icon::Icon;
use hotaru_ui::widget::{CONTROL, icon_button, primary_button, secondary_button};
use hotaru_ui::{radius, space};
use iced::widget::space as spacer;
use iced::widget::{
    button, center, column, container, mouse_area, opaque, pick_list, progress_bar, row, stack,
    svg, text, text_input, tooltip,
};
use iced::{Alignment, Background, Border, Element, Length, Padding};

use super::scan::Results;
use super::updates::{Event, State};
use super::{App, Card, Message, SEARCH, TARGETS, cards, detail, options, sidebar, style, table};
use crate::storage::settings::{Filter, Ports};

impl App {
    pub fn view(&self) -> Element<'_, Message> {
        let palette = self.palette;
        let mut body = row![].spacing(space::M).height(Length::Fill);
        if self.settings.sidebar {
            body = body.push(sidebar::view(self));
        }
        body = body.push(
            column![self.banners(), self.filter_bar(), table::view(self)]
                .spacing(space::S)
                .width(Length::Fill),
        );
        if let Some(host) = self.selected.and_then(|ip| self.results.hosts.get(&ip)) {
            body = body.push(detail::view(self, host));
        }
        let base = container(
            column![
                column![self.header(), options::summary(self)].spacing(space::S),
                body,
                self.status_bar()
            ]
            .spacing(space::M)
            .padding(space::M),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .style(style::background(palette));

        let mut layers = stack![base].width(Length::Fill).height(Length::Fill);
        if let Some(toast) = &self.toast {
            layers = layers.push(self.toast_view(toast));
        }
        if self.scan_options && self.card.is_none() {
            let panel = container(opaque(options::popover(self)))
                .width(Length::Fill)
                .height(Length::Fill)
                .align_x(Alignment::End)
                .padding(Padding {
                    top: space::M + CONTROL + space::S,
                    right: space::M,
                    ..Padding::ZERO
                });
            layers = layers.push(mouse_area(panel).on_press(Message::ScanOptions(false)));
        }
        if let Some(card) = &self.card {
            let dialog = opaque(cards::view(self, card));
            let scrim = mouse_area(
                center(dialog)
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .style(style::scrim(palette)),
            )
            .on_press(Message::CloseCard);
            layers = layers.push(opaque(scrim));
        }
        layers.into()
    }

    fn toast_view<'a>(&self, toast: &'a super::Toast) -> Element<'a, Message> {
        let palette = self.palette;
        let tone = if toast.error {
            palette.danger
        } else {
            palette.success
        };
        let glyph = if toast.error { Icon::Warning } else { Icon::Ok };
        let note = button(
            row![style::icon(glyph, 16.0, tone), text(&toast.text).size(13)]
                .spacing(space::S)
                .align_y(Alignment::Center),
        )
        .padding([space::S, space::M])
        .on_press(Message::DismissToast)
        .style(move |_, _| button::Style {
            background: Some(Background::Color(palette.surface[2])),
            text_color: palette.text,
            border: Border {
                color: palette.border,
                width: 1.0,
                radius: radius::PILL.into(),
            },
            ..button::Style::default()
        });
        container(note)
            .width(Length::Fill)
            .height(Length::Fill)
            .align_x(Alignment::Center)
            .align_y(Alignment::End)
            .padding([56.0, 0.0])
            .into()
    }

    fn header(&self) -> Element<'_, Message> {
        let palette = self.palette;
        let wrong = self.parsed.is_err() && !self.targets.trim().is_empty();
        let targets = text_input("192.168.1.0/24, 10.0.0.1-50, nas.local", &self.targets)
            .id(TARGETS)
            .on_input(Message::TargetsEdited)
            .on_submit(Message::Scan)
            .padding([7.0, space::M])
            .size(15)
            .font(style::MONO)
            .style(style::input(palette, wrong));
        let count = self.target_count();
        let help = tooltip(
            style::icon(Icon::Info, 16.0, palette.muted),
            tip(palette, target_help(palette)),
            tooltip::Position::Bottom,
        );
        let controls = row![
            svg(style::logo()).width(30).height(30),
            text("Hotaru").size(18),
            spacer().width(space::S),
            targets,
            help,
            count,
            icon_button(
                Icon::Star,
                "Save these targets",
                palette,
                false,
                self.parsed
                    .is_ok()
                    .then_some(Message::Show(Card::SaveRange)),
            ),
            self.port_picker(),
        ]
        .spacing(space::S)
        .align_y(Alignment::Center);
        let scan = if self.results.running {
            primary_button(Icon::Stop, "Stop", palette, Message::Stop)
        } else {
            primary_button(Icon::Scan, "Scan", palette, Message::Scan)
        };
        controls
            .push(scan)
            .push(icon_button(
                Icon::Tune,
                "Scan options",
                palette,
                self.scan_options,
                Some(Message::ScanOptions(!self.scan_options)),
            ))
            .push(icon_button(
                Icon::Settings,
                "Settings",
                palette,
                false,
                Some(Message::Show(Card::Settings)),
            ))
            .push(icon_button(
                Icon::Info,
                "About Hotaru",
                palette,
                false,
                Some(Message::Show(Card::About)),
            ))
            .into()
    }

    /// The port menu, and the field for a custom list when that is picked.
    fn port_picker(&self) -> Element<'_, Message> {
        let palette = self.palette;
        let choices = self.settings.port_choices();
        let picked = choices
            .iter()
            .find(|choice| choice.ports == self.settings.ports)
            .cloned();
        let menu = tooltip(
            pick_list(choices, picked, |choice| Message::PortsPicked(choice.ports))
                .text_size(14)
                .width(230)
                .padding([7.0, space::M])
                .on_open(Message::PortsMenu(true))
                .on_close(Message::PortsMenu(false)),
            // The hint would cover the open menu. Only its content changes, so the list keeps
            // its state.
            if self.ports_menu {
                spacer().width(0).height(0).into()
            } else {
                tip(palette, self.port_help())
            },
            tooltip::Position::Bottom,
        );
        let mut picker = row![menu].spacing(space::S).align_y(Alignment::Center);
        if self.settings.ports == Ports::Custom {
            let wrong = self.settings.port_set().is_err();
            picker = picker.push(
                text_input("22,80,8000-8100", &self.settings.custom_ports)
                    .on_input(Message::CustomPortsEdited)
                    .on_submit(Message::Scan)
                    .width(170)
                    .padding([7.0, space::M])
                    .font(style::MONO)
                    .style(style::input(palette, wrong)),
            );
            picker = picker.push(icon_button(
                Icon::Bookmark,
                "Save this port list",
                palette,
                false,
                (!wrong).then_some(Message::Show(Card::SavePorts)),
            ));
        }
        picker.into()
    }

    /// How many hosts the targets name, and how they were understood.
    fn target_count(&self) -> Element<'_, Message> {
        let palette = self.palette;
        match &self.parsed {
            Ok(targets) => tooltip(
                text(hosts(targets.len()))
                    .size(12)
                    .style(style::muted(palette)),
                tip(
                    palette,
                    vec![
                        text("Scans").size(12).style(style::muted(palette)).into(),
                        text(targets.to_string()).size(13).font(style::MONO).into(),
                    ],
                ),
                tooltip::Position::Bottom,
            )
            .into(),
            Err(problem) => tooltip(
                style::badge("Check the targets", palette.danger),
                tip(palette, vec![text(problem.as_str()).size(12).into()]),
                tooltip::Position::Bottom,
            )
            .into(),
        }
    }

    /// What the picked ports are, port by port.
    fn port_help(&self) -> Vec<Element<'_, Message>> {
        let palette = self.palette;
        let (title, description) = match &self.settings.ports {
            Ports::Preset(preset) => (preset.label(), preset.description()),
            Ports::Saved(name) => (name.as_str(), "Your saved list. Change it in Settings."),
            Ports::Custom => (
                "Custom list",
                "Your own ports in the field beside, like 22,80,8000-8100.",
            ),
        };
        let mut lines: Vec<Element<'_, Message>> = vec![
            text(title).size(13).into(),
            text(description)
                .size(12)
                .style(style::muted(palette))
                .into(),
        ];
        if let Ok(set) = self.settings.port_set()
            && !set.is_empty()
            && set.len() <= 64
        {
            let ports: Vec<u16> = set.iter().collect();
            lines.push(spacer().height(space::XS).into());
            lines.push(port_table(palette, &ports));
        }
        lines
    }

    fn filter_bar(&self) -> Element<'_, Message> {
        let palette = self.palette;
        let search = text_input("Search names, vendors, addresses, ports…", &self.search)
            .id(SEARCH)
            .on_input(Message::Search)
            .padding([6.0, space::M])
            .size(13)
            .width(Length::Fill)
            .style(style::input(palette, false));
        let chips = Filter::ALL.into_iter().map(|filter| {
            let selected = self.settings.filter == filter;
            let label = format!("{} {}", filter.label(), self.results.count(filter));
            button(text(label).size(13).wrapping(text::Wrapping::None))
                .padding([space::XS + 1.0, space::M])
                .on_press(Message::Filter(filter))
                .style(move |_, status| button::Style {
                    background: match (selected, status) {
                        (true, _) => Some(Background::Color(palette.surface[2])),
                        (false, button::Status::Hovered) => {
                            Some(Background::Color(palette.surface[1]))
                        }
                        _ => None,
                    },
                    text_color: if selected {
                        palette.text
                    } else {
                        palette.muted
                    },
                    border: Border {
                        radius: radius::PILL.into(),
                        ..Border::default()
                    },
                    ..button::Style::default()
                })
                .into()
        });
        let export = pick_list(Format::ALL, None::<Format>, Message::Export)
            .placeholder("Export…")
            .text_size(13)
            .width(124)
            .padding([6.0, space::M]);
        row![search, row(chips).spacing(space::XS), export]
            .spacing(space::M)
            .align_y(Alignment::Center)
            .into()
    }

    fn banners(&self) -> Element<'_, Message> {
        let palette = self.palette;
        let mut banners = column![].spacing(space::S);
        let banner = |icon: Icon,
                      tone: iced::Color,
                      message: String,
                      actions: Vec<Element<'static, Message>>| {
            let mut line = row![
                style::icon(icon, 16.0, tone),
                text(message).size(13).width(Length::Fill)
            ]
            .spacing(space::S)
            .align_y(Alignment::Center);
            for action in actions {
                line = line.push(action);
            }
            container(line)
                .padding([space::S, space::M])
                .width(Length::Fill)
                .style(style::banner(palette, tone))
        };
        if self.updates.shown
            && let Some(actions) = self.update_actions()
        {
            let tone = if matches!(self.updates.state, State::Failed(_)) {
                palette.danger
            } else {
                palette.accent
            };
            banners = banners.push(banner(Icon::New, tone, self.updates.status(), actions));
        }
        if let Some(taken) = self.results.past {
            banners = banners.push(banner(
                Icon::History,
                palette.warning,
                past_note(&self.results, taken),
                vec![
                    primary_button(Icon::Scan, "Scan again", palette, Message::ScanAgain),
                    secondary_button("Back", palette, Message::BackToLive),
                ],
            ));
        }
        if self.results.icmp_unavailable {
            banners = banners.push(self.ping_banner());
        }
        if !self.results.unresolved.is_empty() {
            banners = banners.push(banner(
                Icon::Warning,
                palette.warning,
                format!("Cannot find {}.", self.results.unresolved.join(", ")),
                vec![],
            ));
        }
        banners.into()
    }

    fn ping_banner(&self) -> Element<'_, Message> {
        let palette = self.palette;
        let line = row![
            style::icon(Icon::Warning, 16.0, palette.warning),
            text(
                "Your user may not send pings (net.ipv4.ping_group_range), so Hotaru knocks on \
                 TCP and UDP ports and asks the network's ARP table instead. Devices beyond \
                 your network that ignore knocks may be missed."
            )
            .size(13)
            .width(Length::Fill),
            secondary_button(
                if self.ping_fix {
                    "Hide fix"
                } else {
                    "How to fix"
                },
                palette,
                Message::TogglePingFix,
            ),
        ]
        .spacing(space::S)
        .align_y(Alignment::Center);
        let mut content = column![line].spacing(space::S);
        if self.ping_fix {
            let command = row![
                text(hotaru_scan::probe::ALLOW_PINGS)
                    .size(12)
                    .font(style::MONO)
                    .width(Length::Fill),
                icon_button(
                    Icon::Copy,
                    "Copy",
                    palette,
                    false,
                    Some(Message::CopyPingFix)
                ),
            ]
            .spacing(space::S)
            .align_y(Alignment::Center);
            content = content.push(
                text("Run this in a terminal to allow pings for every user, then scan again:")
                    .size(12)
                    .style(style::muted(palette)),
            );
            content = content.push(
                container(command)
                    .padding([space::S, space::M])
                    .width(Length::Fill)
                    .style(style::code(palette)),
            );
        }
        container(content)
            .padding([space::S, space::M])
            .width(Length::Fill)
            .style(style::banner(palette, palette.warning))
            .into()
    }

    fn update_actions(&self) -> Option<Vec<Element<'static, Message>>> {
        let palette = self.palette;
        let release = Message::Release;
        let close = || {
            icon_button(
                Icon::Close,
                "Dismiss",
                palette,
                false,
                Some(release(Event::Dismiss)),
            )
        };
        match &self.updates.state {
            State::Available(_) => Some(vec![
                primary_button(
                    Icon::Export,
                    if super::updates::Updates::can_install() {
                        "Update"
                    } else {
                        "Download"
                    },
                    palette,
                    release(Event::Install),
                ),
                secondary_button("What’s new", palette, release(Event::Notes)),
                secondary_button("Skip this version", palette, release(Event::Skip)),
                close(),
            ]),
            State::Installing(_) => Some(vec![]),
            State::Installed(_) => Some(vec![
                primary_button(Icon::Refresh, "Restart", palette, release(Event::Restart)),
                close(),
            ]),
            State::Failed(_) => Some(vec![close()]),
            _ => None,
        }
    }

    fn status_bar(&self) -> Element<'_, Message> {
        let palette = self.palette;
        let results = &self.results;
        let mut bar = row![icon_button(
            Icon::Sidebar,
            if self.settings.sidebar {
                "Hide the sidebar"
            } else {
                "Show the sidebar"
            },
            palette,
            false,
            Some(Message::ToggleSidebar),
        )]
        .spacing(space::M)
        .align_y(Alignment::Center);
        if results.running {
            #[allow(clippy::cast_precision_loss)]
            let (done, total) = (results.probed as f32, results.total.max(1) as f32);
            bar = bar.push(
                progress_bar(0.0..=total, done)
                    .length(180)
                    .girth(6)
                    .style(move |_| progress_bar::Style {
                        background: Background::Color(palette.surface[1]),
                        bar: Background::Color(palette.accent),
                        border: Border {
                            radius: radius::PILL.into(),
                            ..Border::default()
                        },
                    }),
            );
        }
        bar.push(text(self.summary()).size(12).style(style::muted(palette)))
            .into()
    }

    fn summary(&self) -> String {
        let results = &self.results;
        let alive = results.alive();
        if results.running {
            let elapsed = results
                .started
                .map(|started| started.elapsed())
                .unwrap_or_default();
            format!(
                "Scanning {} of {} · {alive} up · {}",
                results.probed,
                results.total,
                seconds(elapsed)
            )
        } else if let Some(taken) = results.past {
            format!("Scan from {} · {alive} up{}", date(taken), changes(results))
        } else if results.cancelled {
            format!(
                "Stopped after {} · {} of {} scanned · {alive} up",
                seconds(results.elapsed),
                results.probed,
                results.total
            )
        } else if results.total > 0 {
            format!(
                "{} scanned in {} · {alive} up{}",
                hosts(results.total),
                seconds(results.elapsed),
                changes(results)
            )
        } else {
            "Ready · F5 scans, ↑↓ pick a host, Ctrl+F searches".to_owned()
        }
    }
}

/// How many hosts changed since the scan compared with, if there is one.
fn changes(results: &Results) -> String {
    let Some(previous) = &results.previous else {
        return String::new();
    };
    let since = if results.past.is_some() {
        format!(" since {}", date(previous.taken))
    } else {
        String::new()
    };
    match results.changes.len() {
        0 => format!(" · nothing changed{since}"),
        1 => format!(" · 1 change{since}"),
        n => format!(" · {n} changes{since}"),
    }
}

/// What the banner over a past scan says: when it was taken and what it is compared with.
fn past_note(results: &Results, taken: i64) -> String {
    let shown = format!("A past scan of {} from {}", results.targets, date(taken));
    match &results.previous {
        Some(previous) if previous.ports != results.ports => format!(
            "{shown}, compared with the scan from {}. Ports are not compared: the scans tried \
             different port lists.",
            date(previous.taken)
        ),
        Some(previous) => format!(
            "{shown}, compared with the scan from {}.",
            date(previous.taken)
        ),
        None => format!("{shown}. Names and ports are as they were then."),
    }
}

/// A tooltip's card, as wide as a short paragraph.
fn tip(palette: hotaru_ui::Palette, lines: Vec<Element<'_, Message>>) -> Element<'_, Message> {
    container(column(lines).spacing(space::XS))
        .padding(space::M)
        .max_width(500)
        .style(style::card(palette))
        .into()
}

/// Ports in columns that read top to bottom: the number, then the service usually behind it.
fn port_table<'a>(palette: hotaru_ui::Palette, ports: &[u16]) -> Element<'a, Message> {
    const PORT: f32 = 44.0;
    const NAME: f32 = 104.0;
    let columns = match ports.len() {
        0..=5 => 1,
        6..=12 => 2,
        _ => 3,
    };
    let per_column = ports.len().div_ceil(columns);
    let table = ports.chunks(per_column.max(1)).map(|chunk| {
        let entries = chunk.iter().map(|&port| {
            row![
                text(port.to_string())
                    .size(12)
                    .font(style::MONO)
                    .width(PORT)
                    .align_x(Alignment::End),
                text(hotaru_scan::ports::service_name(port).unwrap_or(""))
                    .size(12)
                    .style(style::muted(palette))
                    .width(NAME)
                    .wrapping(text::Wrapping::None),
            ]
            .spacing(space::S)
            .into()
        });
        column(entries).spacing(2).into()
    });
    row(table).spacing(space::M).into()
}

/// What the target line understands.
fn target_help<'a>(palette: hotaru_ui::Palette) -> Vec<Element<'a, Message>> {
    let example = |kind: &'a str, sample: &'a str| -> Element<'a, Message> {
        row![
            text(kind).size(12).style(style::muted(palette)).width(80),
            text(sample).size(12).font(style::MONO),
        ]
        .spacing(space::S)
        .into()
    };
    vec![
        text("What to scan").size(13).into(),
        example("Address", "192.168.1.20"),
        example("Range", "192.168.1.1-192.168.1.100"),
        example("Short range", "192.168.1.1-100"),
        example("Subnet", "192.168.1.0/24"),
        example("IPv6", "2001:db8::20"),
        example("Name", "nas.local"),
        text("Separate several with commas or spaces. Press ★ to keep targets in the sidebar.")
            .size(12)
            .style(style::muted(palette))
            .into(),
        text("Scanning your network finds its IPv6 devices too.")
            .size(12)
            .style(style::muted(palette))
            .into(),
    ]
}

pub fn hosts(count: u64) -> String {
    match count {
        1 => "1 host".to_owned(),
        n => format!("{n} hosts"),
    }
}

pub fn seconds(elapsed: std::time::Duration) -> String {
    let seconds = elapsed.as_secs();
    if seconds >= 60 {
        format!("{}:{:02}", seconds / 60, seconds % 60)
    } else {
        format!("{:.1} s", elapsed.as_secs_f32())
    }
}

/// A time in the local zone, like 2026-12-01 14:03.
pub fn date(seconds: i64) -> String {
    jiff::Timestamp::from_second(seconds).map_or_else(
        |_| "an unknown time".to_owned(),
        |time| {
            time.to_zoned(jiff::tz::TimeZone::system())
                .strftime("%Y-%m-%d %H:%M")
                .to_string()
        },
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn counts_and_times_read_well() {
        assert_eq!(hosts(1), "1 host");
        assert_eq!(hosts(254), "254 hosts");
        assert_eq!(seconds(Duration::from_millis(4200)), "4.2 s");
        assert_eq!(seconds(Duration::from_secs(75)), "1:15");
        assert_eq!(date(0).len(), 16);
    }
}
