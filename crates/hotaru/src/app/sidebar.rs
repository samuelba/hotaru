//! The sidebar: this machine's networks, the saved ranges and the past scans, each one click
//! away from the target line.

use hotaru_ui::icon::Icon;
use hotaru_ui::widget::{small_icon_button, small_icon_toggle};
use hotaru_ui::{Palette, radius, space};
use iced::widget::space as spacer;
use iced::widget::{Column, button, column, container, row, scrollable, text};
use iced::{Alignment, Background, Border, Element, Length};

use super::{App, Card, Message, networks, style, view};

const WIDTH: f32 = 250.0;
const PAST_SCANS: usize = 15;

pub fn view(app: &App) -> Element<'_, Message> {
    let palette = app.palette;
    let current = app.targets.trim();
    let mut list = column![
        row![
            section(palette, "Networks"),
            spacer::horizontal(),
            small_icon_button(
                Icon::Refresh,
                "Look for networks again",
                palette,
                Some(Message::RefreshNetworks)
            ),
        ]
        .align_y(Alignment::Center)
    ]
    .spacing(space::XS);
    for network in &app.networks.local {
        let target = network.target().to_string();
        let icon = if network.wireless {
            Icon::Wifi
        } else {
            Icon::Network
        };
        list = list.push(entry(
            palette,
            icon,
            network.interface.clone(),
            networks::details(network),
            current == target,
            Message::UseNetwork(target.clone()),
            None,
        ));
    }
    if let Some(tailnet) = &app.networks.tailnet
        && let Some(targets) = tailnet.targets()
    {
        let target = targets.to_string();
        list = list.push(entry(
            palette,
            Icon::Secure,
            "Tailscale".to_owned(),
            networks::tailnet_details(tailnet),
            current == target,
            Message::UseNetwork(target),
            None,
        ));
    }
    for route in app.networks.routes() {
        let target = route.target().to_string();
        list = list.push(entry(
            palette,
            Icon::Secure,
            "Tailscale subnet".to_owned(),
            vec![target.clone(), format!("Via {}", route.via)],
            current == target,
            Message::UseNetwork(target),
            None,
        ));
    }
    if app.networks.local.is_empty() && app.networks.tailnet.is_none() {
        list = list.push(hint(palette, "No network is up."));
    }

    list = list.push(section(palette, "Saved"));
    for (index, range) in app.ranges.iter().enumerate() {
        list = list.push(entry(
            palette,
            Icon::Bookmark,
            range.name.clone(),
            vec![range.targets.clone()],
            current == range.targets,
            Message::UseRange(index),
            Some(Action {
                icon: Icon::Delete,
                label: "Forget",
                active: false,
                message: Message::RemoveRange(range.name.clone()),
            }),
        ));
    }
    if app.ranges.is_empty() {
        list = list.push(hint(palette, "Press ★ to keep the targets you scan often."));
    }

    list = history(app, list);

    container(
        scrollable(list.padding(space::S))
            .spacing(0.0)
            .height(Length::Fill),
    )
    .width(WIDTH)
    .height(Length::Fill)
    .style(style::panel(palette))
    .into()
}

/// The past scans, and a ⇄ on each one that can be compared with the scan on screen.
fn history<'a>(app: &'a App, mut list: Column<'a, Message>) -> Column<'a, Message> {
    let palette = app.palette;
    let clear = (!app.history.is_empty()).then_some(Message::Show(Card::ConfirmClearHistory));
    list = list.push(
        row![
            section(palette, "History"),
            spacer::horizontal(),
            small_icon_button(Icon::Delete, "Clear history", palette, clear),
        ]
        .align_y(Alignment::Center),
    );
    let shown = app.results.past;
    let baseline = app.results.previous.as_ref().map(|snapshot| snapshot.taken);
    for (index, snapshot) in app.history.iter().enumerate().rev().take(PAST_SCANS) {
        let is_shown = shown == Some(snapshot.taken);
        let comparable = shown.is_some() && !is_shown && snapshot.targets == app.results.targets;
        let compare = comparable.then(|| {
            let active = baseline == Some(snapshot.taken);
            Action {
                icon: Icon::Compare,
                label: if active {
                    "Stop comparing"
                } else {
                    "Compare with the shown scan"
                },
                active,
                message: Message::CompareWith(index),
            }
        });
        list = list.push(entry(
            palette,
            Icon::History,
            view::date(snapshot.taken),
            vec![format!(
                "{} · {} up",
                snapshot.targets,
                snapshot.hosts.len()
            )],
            is_shown,
            Message::ShowPast(index),
            compare,
        ));
    }
    if app.history.is_empty() {
        list = list.push(hint(
            palette,
            "Finished scans are kept here. Open one, then press ⇄ on another scan of the same \
             targets to see what changed.",
        ));
    } else if shown.is_none() {
        list = list.push(hint(
            palette,
            "Open a scan to compare it with another of the same targets.",
        ));
    }
    list
}

fn section(palette: Palette, title: &str) -> Element<'_, Message> {
    container(
        text(title.to_uppercase())
            .size(11)
            .style(style::muted(palette)),
    )
    .padding([space::S, space::S])
    .into()
}

fn hint(palette: Palette, note: &str) -> Element<'_, Message> {
    container(text(note).size(12).style(style::muted(palette)))
        .padding([0.0, space::S])
        .into()
}

/// A small button at the end of an entry.
struct Action {
    icon: Icon,
    label: &'static str,
    active: bool,
    message: Message,
}

fn entry<'a>(
    palette: Palette,
    icon: Icon,
    title: String,
    details: Vec<String>,
    current: bool,
    on_press: Message,
    action: Option<Action>,
) -> Element<'a, Message> {
    let tone = if current {
        palette.accent
    } else {
        palette.muted
    };
    let label = column![text(title).size(13).wrapping(text::Wrapping::None)]
        .extend(details.into_iter().map(|detail| {
            text(detail)
                .size(11)
                .style(style::muted(palette))
                .wrapping(text::Wrapping::None)
                .into()
        }))
        .spacing(2)
        .width(Length::Fill)
        .clip(true);
    let mut content = row![style::icon(icon, 15.0, tone), label]
        .spacing(space::S)
        .align_y(Alignment::Center);
    if let Some(action) = action {
        content = content.push(small_icon_toggle(
            action.icon,
            action.label,
            palette,
            action.active,
            Some(action.message),
        ));
    }
    button(content)
        .padding([space::XS + 2.0, space::S])
        .width(Length::Fill)
        .on_press(on_press)
        .style(move |_, status| button::Style {
            background: match (current, status) {
                (true, _) | (false, button::Status::Hovered) => {
                    Some(Background::Color(palette.surface[1]))
                }
                _ => None,
            },
            text_color: palette.text,
            border: Border {
                radius: radius::CONTROL.into(),
                ..Border::default()
            },
            ..button::Style::default()
        })
        .into()
}

#[cfg(test)]
mod tests {
    use hotaru_scan::history::Snapshot;

    use super::*;
    use crate::app::scan::Results;

    #[test]
    fn clearing_the_history_leaves_the_past_scan() {
        let (mut app, _) = App::new();
        let snapshot = Snapshot {
            targets: "192.168.1.0/24".to_owned(),
            ports: "common".to_owned(),
            taken: 1,
            hosts: Vec::new(),
        };
        app.history = vec![snapshot.clone()];
        app.results = Results::past(&snapshot, None);
        let _ = app.update(Message::Show(Card::ConfirmClearHistory));
        let _ = app.update(Message::ClearHistory);
        assert!(app.history.is_empty());
        assert_eq!(app.results.past, None);
        assert_eq!(app.card, None);
    }

    fn scan(taken: i64, hosts: &[u8]) -> Snapshot {
        Snapshot {
            targets: "192.168.1.0/24".to_owned(),
            ports: "common".to_owned(),
            taken,
            hosts: hosts
                .iter()
                .map(|&last| hotaru_scan::history::Seen {
                    ip: std::net::IpAddr::from([192, 168, 1, last]),
                    ipv6: Vec::new(),
                    mac: None,
                    name: None,
                    ports: Vec::new(),
                    ping: None,
                })
                .collect(),
        }
    }

    fn compared(app: &App) -> (Option<i64>, Option<i64>) {
        (
            app.results.past,
            app.results.previous.as_ref().map(|snapshot| snapshot.taken),
        )
    }

    #[test]
    fn two_past_scans_are_compared_older_to_newer() {
        let (mut app, _) = App::new();
        app.history = vec![scan(1, &[1, 2]), scan(2, &[1, 3])];

        let _ = app.update(Message::CompareWith(0));
        assert_eq!(compared(&app), (None, None), "nothing to compare with yet");

        let _ = app.update(Message::ShowPast(1));
        let _ = app.update(Message::CompareWith(0));
        assert_eq!(compared(&app), (Some(2), Some(1)));
        assert_eq!(app.results.changes.len(), 2);

        let _ = app.update(Message::CompareWith(0));
        assert_eq!(compared(&app), (Some(2), None), "pressing again stops");
        assert!(app.results.changes.is_empty());

        let _ = app.update(Message::ShowPast(0));
        let _ = app.update(Message::CompareWith(1));
        assert_eq!(
            compared(&app),
            (Some(2), Some(1)),
            "the newer scan is shown"
        );
    }

    #[test]
    fn opening_the_shown_scan_again_goes_back() {
        let (mut app, _) = App::new();
        app.history = vec![scan(1, &[1, 2]), scan(2, &[1, 3])];

        let _ = app.update(Message::ShowPast(1));
        let _ = app.update(Message::CompareWith(0));
        let _ = app.update(Message::ShowPast(1));
        assert_eq!(compared(&app), (None, None));
    }

    #[test]
    fn only_scans_of_the_same_targets_are_compared() {
        let (mut app, _) = App::new();
        let office = Snapshot {
            targets: "172.16.0.0/24".to_owned(),
            ..scan(3, &[1])
        };
        app.history = vec![scan(1, &[1, 2]), office];
        let _ = app.update(Message::ShowPast(0));
        let _ = app.update(Message::CompareWith(1));
        assert_eq!(compared(&app), (Some(1), None));
        assert!(app.results.changes.is_empty());
    }
}
