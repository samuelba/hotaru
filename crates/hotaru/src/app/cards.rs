//! Dialogs over the window: settings, about, saving a range, confirming a large scan and the
//! first-run note.

use hotaru_scan::Options;
use hotaru_scan::probe::Method;
use hotaru_ui::icon::Icon;
use hotaru_ui::space;
use hotaru_ui::widget::{icon_button, pill, primary_button, secondary_button, small_icon_button};
use iced::widget::space as spacer;
use iced::widget::{
    checkbox, column, container, pick_list, row, scrollable, svg, text, text_input, toggler,
};
use iced::{Alignment, Element, Length};

use super::{App, Card, Message, style, updates};
use crate::desktop::open;
use crate::storage::settings::{Appearance, Column, Opener, Settings};

pub const RANGE_NAME: &str = "range-name";
pub const PORTS_NAME: &str = "ports-name";
const WEBSITE: &str = "https://samuelba.dev/hotaru";
const SOURCE: &str = "https://github.com/samuelba/hotaru";

/// One change in the settings card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Setting {
    Method(Method),
    PingCount(u8),
    PingTimeout(u32),
    PortTimeout(u32),
    Concurrency(usize),
    Names(bool),
    Discovery(bool),
    Services(bool),
    Ipv6(bool),
    ResetScan,
    Column(Column, bool),
    Appearance(Appearance),
    Updates(bool),
    History(usize),
    OpenerName(usize, String),
    OpenerCommand(usize, String),
    AddOpener,
    RemoveOpener(usize),
    PortListName(usize, String),
    PortListPorts(usize, String),
    AddPortList,
    RemovePortList(usize),
}

impl Setting {
    pub fn apply(self, settings: &mut Settings) {
        let scan = &mut settings.scan;
        match self {
            Setting::Method(method) => scan.method = method,
            Setting::PingCount(count) => scan.ping_count = count,
            Setting::PingTimeout(ms) => scan.ping_timeout_ms = ms,
            Setting::PortTimeout(ms) => scan.port_timeout_ms = ms,
            Setting::Concurrency(hosts) => scan.concurrency = hosts,
            Setting::Names(on) => scan.resolve_names = on,
            Setting::Discovery(on) => scan.discovery = on,
            Setting::Services(on) => scan.services = on,
            Setting::Ipv6(on) => scan.ipv6 = on,
            Setting::ResetScan => *scan = Options::default(),
            Setting::Column(column, shown) => {
                let wanted = |candidate: &Column| {
                    if *candidate == column {
                        shown
                    } else {
                        settings.columns.contains(candidate)
                    }
                };
                settings.columns = Column::ALL.into_iter().filter(wanted).collect();
            }
            Setting::Appearance(appearance) => settings.appearance = appearance,
            Setting::Updates(on) => settings.check_updates = on,
            Setting::History(count) => settings.history = count,
            Setting::OpenerName(index, name) => {
                if let Some(opener) = settings.openers.get_mut(index) {
                    opener.name = name;
                }
            }
            Setting::OpenerCommand(index, command) => {
                if let Some(opener) = settings.openers.get_mut(index) {
                    opener.command = command;
                }
            }
            Setting::AddOpener => settings.openers.push(Opener {
                name: "Ping".to_owned(),
                command: "xdg-terminal-exec ping {ip}".to_owned(),
            }),
            Setting::RemoveOpener(index) => {
                if index < settings.openers.len() {
                    settings.openers.remove(index);
                }
            }
            Setting::PortListName(index, name) => settings.rename_port_list(index, name),
            Setting::PortListPorts(index, ports) => {
                if let Some(list) = settings.port_lists.get_mut(index) {
                    list.ports = ports;
                }
            }
            Setting::AddPortList => settings.add_port_list(),
            Setting::RemovePortList(index) => settings.remove_port_list(index),
        }
    }
}

pub fn view<'a>(app: &'a App, card: &'a Card) -> Element<'a, Message> {
    let palette = app.palette;
    let (width, content): (f32, Element<'a, Message>) = match card {
        Card::Settings => (620.0, settings(app)),
        Card::About => (440.0, about(app)),
        Card::SaveRange => (460.0, save_range(app)),
        Card::SavePorts => (460.0, save_ports(app)),
        Card::ConfirmLarge(count) => (460.0, confirm(app, *count)),
        Card::ConfirmClearHistory => (460.0, confirm_clear_history(app)),
        Card::Notice => (480.0, notice(app)),
    };
    container(content)
        .padding(space::XL)
        .width(width)
        .max_height(680)
        .style(style::card(palette))
        .into()
}

fn title<'a>(app: &App, title: &'a str) -> Element<'a, Message> {
    row![
        text(title).size(20).width(Length::Fill),
        icon_button(
            Icon::Close,
            "Close",
            app.palette,
            false,
            Some(Message::CloseCard)
        ),
    ]
    .align_y(Alignment::Center)
    .into()
}

pub(super) fn heading<'a>(app: &App, label: &'a str) -> Element<'a, Message> {
    text(label.to_uppercase())
        .size(11)
        .style(style::muted(app.palette))
        .into()
}

pub(super) fn field<'a>(
    label: &'a str,
    control: impl Into<Element<'a, Message>>,
) -> Element<'a, Message> {
    row![text(label).size(13).width(Length::Fill), control.into()]
        .spacing(space::M)
        .align_y(Alignment::Center)
        .into()
}

pub(super) fn switch(label: &str, on: bool, change: fn(bool) -> Setting) -> Element<'_, Message> {
    toggler(on)
        .label(label)
        .text_size(13)
        .on_toggle(move |on| Message::Setting(change(on)))
        .into()
}

pub(super) fn choice<'a, T>(
    options: &'a [T],
    selected: T,
    change: fn(T) -> Setting,
) -> Element<'a, Message>
where
    T: ToString + PartialEq + Clone + 'a,
{
    pick_list(options, Some(selected), move |value| {
        Message::Setting(change(value))
    })
    .text_size(13)
    .width(150)
    .into()
}

const HISTORY: [usize; 4] = [20, 50, 100, 500];

fn settings(app: &App) -> Element<'_, Message> {
    column![
        title(app, "Settings"),
        scrollable(
            column![columns(app), port_lists(app), openers(app), general(app)]
                .spacing(space::XL)
                .padding(iced::Padding {
                    right: space::XL,
                    left: space::S,
                    ..iced::Padding::ZERO
                }),
        )
        .height(Length::Shrink),
    ]
    .spacing(space::L)
    .into()
}

fn columns(app: &App) -> Element<'_, Message> {
    let columns = Column::ALL.into_iter().map(|column| {
        checkbox(app.settings.columns.contains(&column))
            .label(column.label())
            .text_size(13)
            .on_toggle(move |shown| Message::Setting(Setting::Column(column, shown)))
            .into()
    });
    let mut column_rows = column![heading(app, "Columns")].spacing(space::S);
    let columns: Vec<Element<'_, Message>> = columns.collect();
    let mut columns = columns.into_iter();
    loop {
        let line: Vec<_> = columns.by_ref().take(4).collect();
        if line.is_empty() {
            break;
        }
        column_rows = column_rows.push(
            row(line
                .into_iter()
                .map(|item| container(item).width(Length::FillPortion(1)).into()))
            .spacing(space::S),
        );
    }
    column_rows.into()
}

fn port_lists(app: &App) -> Element<'_, Message> {
    let palette = app.palette;
    let mut lists = column![
        heading(app, "Port lists"),
        text("Your own lists in the port menu, like 22,80,8000-8100. A custom list is saved with the bookmark beside it.")
            .size(12)
            .style(style::muted(palette)),
    ]
    .spacing(space::S);
    for (index, list) in app.settings.port_lists.iter().enumerate() {
        let wrong = list.ports.parse::<hotaru_scan::PortSet>().is_err();
        lists = lists.push(
            row![
                text_input("Name", &list.name)
                    .on_input(move |name| Message::Setting(Setting::PortListName(index, name)))
                    .size(13)
                    .padding([5.0, space::S])
                    .width(130)
                    .style(style::input(palette, list.name.trim().is_empty())),
                text_input("22,80,8000-8100", &list.ports)
                    .on_input(move |ports| Message::Setting(Setting::PortListPorts(index, ports)))
                    .size(13)
                    .padding([5.0, space::S])
                    .font(style::MONO)
                    .style(style::input(palette, wrong)),
                small_icon_button(
                    Icon::Delete,
                    "Remove",
                    palette,
                    Some(Message::Setting(Setting::RemovePortList(index)))
                ),
            ]
            .spacing(space::S)
            .align_y(Alignment::Center),
        );
    }
    lists = lists.push(secondary_button(
        "Add a port list",
        palette,
        Message::Setting(Setting::AddPortList),
    ));
    lists.into()
}

fn openers(app: &App) -> Element<'_, Message> {
    let palette = app.palette;
    let mut openers = column![
        heading(app, "Open with"),
        text("Your own commands for the selected host. {ip}, {hostname}, {mac} and {port} are filled in; no shell runs them.")
            .size(12)
            .style(style::muted(palette)),
    ]
    .spacing(space::S);
    for (index, opener) in app.settings.openers.iter().enumerate() {
        let wrong = open::custom(
            &opener.name,
            &opener.command,
            &hotaru_scan::Host::new(std::net::Ipv4Addr::LOCALHOST),
        )
        .is_none();
        openers = openers.push(
            row![
                text_input("Name", &opener.name)
                    .on_input(move |name| Message::Setting(Setting::OpenerName(index, name)))
                    .size(13)
                    .padding([5.0, space::S])
                    .width(130)
                    .style(style::input(palette, false)),
                text_input("remmina -c rdp://{ip}", &opener.command)
                    .on_input(move |command| Message::Setting(Setting::OpenerCommand(
                        index, command
                    )))
                    .size(13)
                    .padding([5.0, space::S])
                    .font(style::MONO)
                    .style(style::input(palette, wrong)),
                small_icon_button(
                    Icon::Delete,
                    "Remove",
                    palette,
                    Some(Message::Setting(Setting::RemoveOpener(index)))
                ),
            ]
            .spacing(space::S)
            .align_y(Alignment::Center),
        );
    }
    openers = openers.push(secondary_button(
        "Add a command",
        palette,
        Message::Setting(Setting::AddOpener),
    ));
    openers.into()
}

fn general(app: &App) -> Element<'_, Message> {
    let palette = app.palette;
    let appearance = row![
        pill(
            "System",
            app.settings.appearance == Appearance::System,
            palette,
            Message::Setting(Setting::Appearance(Appearance::System))
        ),
        pill(
            "Light",
            app.settings.appearance == Appearance::Light,
            palette,
            Message::Setting(Setting::Appearance(Appearance::Light))
        ),
        pill(
            "Dark",
            app.settings.appearance == Appearance::Dark,
            palette,
            Message::Setting(Setting::Appearance(Appearance::Dark))
        ),
    ]
    .spacing(space::XS);
    column![
        heading(app, "General"),
        field("Appearance", appearance),
        field(
            "Past scans to keep",
            choice(&HISTORY, app.settings.history, Setting::History)
        ),
        switch(
            "Look for updates once a day",
            app.settings.check_updates,
            Setting::Updates
        ),
    ]
    .spacing(space::S)
    .into()
}

fn about(app: &App) -> Element<'_, Message> {
    let palette = app.palette;
    let checking = matches!(
        app.updates.state,
        updates::State::Checking | updates::State::Installing(_)
    );
    let check = if checking {
        secondary_button("Looking…", palette, Message::CloseCard)
    } else {
        secondary_button(
            "Check for updates",
            palette,
            Message::Release(updates::Event::Check { manual: true }),
        )
    };
    let mut actions = row![check].spacing(space::S);
    if matches!(app.updates.state, updates::State::Available(_)) {
        actions = actions.push(primary_button(
            Icon::Export,
            "Update",
            palette,
            Message::Release(updates::Event::Install),
        ));
    }
    column![
        row![
            svg(style::logo()).width(64).height(64),
            column![
                text("Hotaru").size(24),
                text(app.updates.status()).size(13).style(style::muted(palette)),
            ]
            .spacing(space::XS)
            .width(Length::Fill),
            icon_button(Icon::Close, "Close", palette, false, Some(Message::CloseCard)),
        ]
        .spacing(space::L)
        .align_y(Alignment::Center),
        text("A friendly network scanner. Like fireflies at night, the devices on your network light up as they answer.")
            .size(13),
        text("Made by Samuel Bachmann").size(13),
        actions,
        row![
            secondary_button("Website", palette, Message::Open(link(WEBSITE))),
            secondary_button("Source code", palette, Message::Open(link(SOURCE))),
        ]
        .spacing(space::S),
        text("MIT licensed. Icons by Lucide (ISC). Vendor names from the IEEE registry.")
            .size(11)
            .style(style::muted(palette)),
    ]
    .spacing(space::L)
    .into()
}

fn link(url: &str) -> open::Action {
    open::Action {
        label: url.to_owned(),
        kind: open::Kind::Browser,
        program: "xdg-open".to_owned(),
        args: vec![url.to_owned()],
    }
}

fn save_range(app: &App) -> Element<'_, Message> {
    let palette = app.palette;
    let named = !app.range_name.trim().is_empty();
    column![
        title(app, "Save these targets"),
        container(text(app.targets.trim()).size(13).font(style::MONO))
            .padding(space::S)
            .width(Length::Fill)
            .style(style::panel(palette)),
        text_input("A name, like Home or Office", &app.range_name)
            .id(RANGE_NAME)
            .on_input(Message::RangeNameEdited)
            .on_submit(Message::SaveRange)
            .padding([7.0, space::M])
            .style(style::input(palette, false)),
        row![
            spacer::horizontal(),
            secondary_button("Cancel", palette, Message::CloseCard),
            if named {
                primary_button(Icon::Star, "Save", palette, Message::SaveRange)
            } else {
                secondary_button("Save", palette, Message::RangeNameEdited(String::new()))
            },
        ]
        .spacing(space::S),
    ]
    .spacing(space::L)
    .into()
}

fn save_ports(app: &App) -> Element<'_, Message> {
    let palette = app.palette;
    let named = !app.ports_name.trim().is_empty();
    column![
        title(app, "Save this port list"),
        container(text(app.settings.port_key()).size(13).font(style::MONO))
            .padding(space::S)
            .width(Length::Fill)
            .style(style::panel(palette)),
        text_input("A name, like Printers or Cameras", &app.ports_name)
            .id(PORTS_NAME)
            .on_input(Message::PortsNameEdited)
            .on_submit(Message::SavePorts)
            .padding([7.0, space::M])
            .style(style::input(palette, false)),
        row![
            spacer::horizontal(),
            secondary_button("Cancel", palette, Message::CloseCard),
            if named {
                primary_button(Icon::Bookmark, "Save", palette, Message::SavePorts)
            } else {
                secondary_button("Save", palette, Message::PortsNameEdited(String::new()))
            },
        ]
        .spacing(space::S),
    ]
    .spacing(space::L)
    .into()
}

fn confirm(app: &App, count: u64) -> Element<'_, Message> {
    let palette = app.palette;
    column![
        title(app, "Scan this many hosts?"),
        text(format!(
            "These targets hold {count} addresses. A scan that size takes a while and sends a \
             lot of traffic. Only scan networks you own or are allowed to scan."
        ))
        .size(13),
        row![
            spacer::horizontal(),
            secondary_button("Cancel", palette, Message::CloseCard),
            primary_button(Icon::Scan, "Scan anyway", palette, Message::ScanConfirmed),
        ]
        .spacing(space::S),
    ]
    .spacing(space::L)
    .into()
}

fn confirm_clear_history(app: &App) -> Element<'_, Message> {
    let palette = app.palette;
    column![
        title(app, "Clear the history?"),
        text(format!(
            "Hotaru forgets {}. New scans can then no longer show who came or went since the \
             last one.",
            match app.history.len() {
                1 => "the past scan".to_owned(),
                count => format!("all {count} past scans"),
            }
        ))
        .size(13),
        row![
            spacer::horizontal(),
            secondary_button("Cancel", palette, Message::CloseCard),
            primary_button(Icon::Delete, "Clear", palette, Message::ClearHistory),
        ]
        .spacing(space::S),
    ]
    .spacing(space::L)
    .into()
}

fn notice(app: &App) -> Element<'_, Message> {
    let palette = app.palette;
    column![
        row![
            svg(style::logo()).width(48).height(48),
            text("Welcome to Hotaru").size(20),
        ]
        .spacing(space::M)
        .align_y(Alignment::Center),
        text(
            "Hotaru finds devices by pinging every address in a range and knocking on their \
              ports, then asks them who they are. Your own network is filled in already."
        )
        .size(13),
        text(
            "Only scan networks you own or are allowed to scan: elsewhere a scan can look \
              like an attack."
        )
        .size(13)
        .color(palette.warning),
        row![
            spacer::horizontal(),
            primary_button(Icon::Done, "Got it", palette, Message::CloseCard),
        ],
    ]
    .spacing(space::L)
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::settings::Ports;

    #[test]
    fn columns_keep_their_order_when_shown_again() {
        let mut settings = Settings::default();
        Setting::Column(Column::Vendor, false).apply(&mut settings);
        assert!(!settings.columns.contains(&Column::Vendor));
        Setting::Column(Column::Kind, true).apply(&mut settings);
        Setting::Column(Column::Vendor, true).apply(&mut settings);
        let kind = settings.columns.iter().position(|c| *c == Column::Kind);
        let vendor = settings.columns.iter().position(|c| *c == Column::Vendor);
        assert!(kind < vendor);
    }

    #[test]
    fn openers_are_added_edited_and_removed() {
        let mut settings = Settings::default();
        Setting::AddOpener.apply(&mut settings);
        Setting::OpenerName(0, "RDP".to_owned()).apply(&mut settings);
        Setting::OpenerCommand(0, "remmina rdp://{ip}".to_owned()).apply(&mut settings);
        assert_eq!(settings.openers[0].name, "RDP");
        Setting::RemoveOpener(5).apply(&mut settings);
        Setting::RemoveOpener(0).apply(&mut settings);
        assert!(settings.openers.is_empty());
    }

    #[test]
    fn port_lists_are_edited_and_removed() {
        let mut settings = Settings::default();
        settings.save_port_list("Printers", "515,631");
        Setting::PortListPorts(0, "515,631,9100".to_owned()).apply(&mut settings);
        Setting::PortListName(0, "Print".to_owned()).apply(&mut settings);
        assert_eq!(settings.port_set().unwrap().to_string(), "515,631,9100");
        Setting::RemovePortList(0).apply(&mut settings);
        assert!(settings.port_lists.is_empty());
        assert_eq!(settings.custom_ports, "515,631,9100");
        Setting::AddPortList.apply(&mut settings);
        Setting::AddPortList.apply(&mut settings);
        let names: Vec<&str> = settings
            .port_lists
            .iter()
            .map(|list| list.name.as_str())
            .collect();
        assert_eq!(names, ["Port list", "Port list 2"]);
        assert_eq!(settings.ports, Ports::Custom);
    }

    #[test]
    fn scan_options_change() {
        let mut settings = Settings::default();
        Setting::Method(Method::Tcp).apply(&mut settings);
        Setting::PingTimeout(250).apply(&mut settings);
        Setting::Discovery(false).apply(&mut settings);
        Setting::Ipv6(false).apply(&mut settings);
        Setting::Updates(false).apply(&mut settings);
        assert_eq!(settings.scan.method, Method::Tcp);
        assert_eq!(settings.scan.ping_timeout_ms, 250);
        assert!(!settings.scan.discovery);
        assert!(!settings.scan.ipv6);
        assert!(!settings.check_updates);
        Setting::ResetScan.apply(&mut settings);
        assert_eq!(settings.scan, Options::default());
        assert!(!settings.check_updates);
    }
}
