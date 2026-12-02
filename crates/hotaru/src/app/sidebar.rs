//! The sidebar: this machine's networks, the saved ranges and the past scans, each one click
//! away from the target line.

use hotaru_ui::icon::Icon;
use hotaru_ui::widget::small_icon_button;
use hotaru_ui::{Palette, radius, space};
use iced::widget::space as spacer;
use iced::widget::{button, column, container, row, scrollable, text};
use iced::{Alignment, Background, Border, Element, Length};

use super::{App, Card, Message, style, view};

const WIDTH: f32 = 250.0;
const PAST_SCANS: usize = 15;

pub fn view(app: &App) -> Element<'_, Message> {
    let palette = app.palette;
    let current = app.targets.trim();
    let mut list = column![section(palette, "Networks")].spacing(space::XS);
    for (index, network) in app.networks.iter().enumerate() {
        let target = network.target().to_string();
        let icon = if network.wireless {
            Icon::Wifi
        } else {
            Icon::Network
        };
        let detail = match network.gateway {
            Some(gateway) => format!("{target} · via {gateway}"),
            None => target.clone(),
        };
        list = list.push(entry(
            palette,
            icon,
            network.interface.clone(),
            detail,
            current == target,
            Message::UseNetwork(index),
            None,
        ));
    }
    if app.networks.is_empty() {
        list = list.push(hint(palette, "No network is up."));
    }

    list = list.push(section(palette, "Saved"));
    for (index, range) in app.ranges.iter().enumerate() {
        list = list.push(entry(
            palette,
            Icon::Bookmark,
            range.name.clone(),
            range.targets.clone(),
            current == range.targets,
            Message::UseRange(index),
            Some(Message::RemoveRange(range.name.clone())),
        ));
    }
    if app.ranges.is_empty() {
        list = list.push(hint(palette, "Press ★ to keep the targets you scan often."));
    }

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
    for (index, snapshot) in app.history.iter().enumerate().rev().take(PAST_SCANS) {
        list = list.push(entry(
            palette,
            Icon::History,
            view::date(snapshot.taken),
            format!("{} · {} up", snapshot.targets, snapshot.hosts.len()),
            shown == Some(snapshot.taken),
            Message::ShowPast(index),
            None,
        ));
    }
    if app.history.is_empty() {
        list = list.push(hint(palette, "Finished scans are kept here to compare."));
    }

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

fn entry<'a>(
    palette: Palette,
    icon: Icon,
    title: String,
    detail: String,
    current: bool,
    on_press: Message,
    remove: Option<Message>,
) -> Element<'a, Message> {
    let tone = if current {
        palette.accent
    } else {
        palette.muted
    };
    let label = column![
        text(title).size(13).wrapping(text::Wrapping::None),
        text(detail)
            .size(11)
            .style(style::muted(palette))
            .wrapping(text::Wrapping::None),
    ]
    .spacing(2)
    .width(Length::Fill)
    .clip(true);
    let mut content = row![style::icon(icon, 15.0, tone), label]
        .spacing(space::S)
        .align_y(Alignment::Center);
    if let Some(remove) = remove {
        content = content.push(small_icon_button(
            Icon::Delete,
            "Forget",
            palette,
            Some(remove),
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
        app.results = Results::past(&snapshot);
        let _ = app.update(Message::Show(Card::ConfirmClearHistory));
        let _ = app.update(Message::ClearHistory);
        assert!(app.history.is_empty());
        assert_eq!(app.results.past, None);
        assert_eq!(app.card, None);
    }
}
