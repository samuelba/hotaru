//! Hotaru's window: a target line and a Scan button above a live table of the hosts that answered,
//! with the networks and saved ranges beside it and the selected host's details on the right.

mod cards;
mod detail;
mod networks;
mod options;
#[cfg(test)]
mod preview;
mod scan;
mod sidebar;
mod style;
mod table;
mod updates;
mod view;

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use hotaru_scan::device::Known;
use hotaru_scan::export::{self, Format, Row};
use hotaru_scan::history::Snapshot;
use hotaru_scan::{Mac, ScanEvent, ScanSpec, Targets};
use hotaru_ui::{Palette, Scheme};
use iced::keyboard::{self, Key, key::Named};
use iced::widget::{operation, scrollable};
use iced::{Subscription, Task, Theme, window};
use networks::Networks;
use tokio_util::sync::CancellationToken;

use crate::desktop::ipc::Request;
use crate::desktop::{activation, appearance, ipc, open, portal};
use crate::storage::history;
use crate::storage::inventory::Inventory;
use crate::storage::ranges::{self, Range};
use crate::storage::settings::{Appearance, Filter, Ports, Settings};
use crate::storage::window::Geometry;
use scan::{Results, Sort, SortKey};

pub use cards::Setting;

const SEARCH: &str = "search";
const TARGETS: &str = "targets";
const LIVE_PING_SAMPLES: usize = 60;
const MIN_SIZE: iced::Size = iced::Size::new(880.0, 540.0);

/// Opens the window, activated with the launcher's `token` so the launch is seen as done.
pub fn run(token: Option<String>) -> iced::Result {
    let geometry = Geometry::load();
    let boot = move || {
        let (mut app, task) = App::new();
        app.geometry = geometry;
        let raised = token
            .clone()
            .map_or_else(Task::none, |token| raise(Some(token)));
        (app, Task::batch([task, raised]))
    };
    iced::application(boot, App::update, App::view)
        .title(App::title)
        .theme(App::theme)
        .subscription(App::subscription)
        .antialiasing(true)
        .window(window::Settings {
            size: iced::Size::new(geometry.width, geometry.height).max(MIN_SIZE),
            min_size: Some(MIN_SIZE),
            maximized: geometry.maximized,
            // The window closes itself once its size is saved.
            exit_on_close_request: false,
            platform_specific: window::settings::PlatformSpecific {
                application_id: crate::APP_ID.to_owned(),
                ..Default::default()
            },
            ..window::Settings::default()
        })
        .run()
}

/// Brings the window to the front. On Wayland that takes the activation `token` of whatever the
/// user clicked; without one, or when it cannot be used, the window asks for focus itself.
fn raise(token: Option<String>) -> Task<Message> {
    window::latest().and_then(move |id| match token.clone() {
        Some(token) => {
            window::run(id, move |window| activation::activate(window, &token)).then(move |done| {
                if done {
                    Task::none()
                } else {
                    window::gain_focus(id)
                }
            })
        }
        None => window::gain_focus(id),
    })
}

/// Puts the window in full screen, or takes it out.
fn toggle_fullscreen() -> Task<Message> {
    window::latest().and_then(|id| {
        window::mode(id).then(move |mode| {
            let next = if mode == window::Mode::Fullscreen {
                window::Mode::Windowed
            } else {
                window::Mode::Fullscreen
            };
            window::set_mode(id, next)
        })
    })
}

#[derive(Debug, Clone, PartialEq)]
pub enum Card {
    Settings,
    About,
    SaveRange,
    SavePorts,
    ConfirmLarge(u64),
    ConfirmClearHistory,
    Notice,
}

#[derive(Debug, Clone)]
pub enum Message {
    TargetsEdited(String),
    PortsPicked(Ports),
    /// The port menu opened or closed.
    PortsMenu(bool),
    CustomPortsEdited(String),
    PortsNameEdited(String),
    SavePorts,
    Scan,
    ScanConfirmed,
    Stop,
    /// An event of the scan with this generation; events of earlier scans are dropped.
    Scanned(u64, ScanEvent),
    /// Selects the host, or deselects it when it already is.
    Select(IpAddr),
    Deselect,
    SortBy(SortKey),
    Scrolled(scrollable::Viewport),
    Filter(Filter),
    Search(String),
    ToggleSidebar,
    /// Puts this network's targets on the target line.
    UseNetwork(String),
    /// The machine's networks, read again after the kernel announced a change.
    NetworksChanged(Networks),
    /// Reads the machine's networks again, as asked.
    RefreshNetworks,
    UseRange(usize),
    RemoveRange(String),
    /// Shows this past scan, or goes back when it already is on screen.
    ShowPast(usize),
    /// Compare the past scan on screen with this one of the history, or stop if it already is.
    CompareWith(usize),
    ClearHistory,
    BackToLive,
    /// Scan the targets of the past scan on screen again.
    ScanAgain,
    RangeNameEdited(String),
    SaveRange,
    LabelEdited(String),
    LabelSaved,
    Open(open::Action),
    Copy(String),
    /// Shows or hides how to allow pings.
    TogglePingFix,
    CopyPingFix,
    Wake(Mac),
    Woke(Result<(), String>),
    ToggleLivePing,
    PingTick,
    Pinged(IpAddr, Option<f32>),
    Export(Format),
    ExportTo(Format, Result<Option<PathBuf>, String>),
    Show(Card),
    CloseCard,
    ScanOptions(bool),
    Setting(Setting),
    Ipc(Request),
    SystemScheme(Scheme),
    Key(keyboard::Key, keyboard::Modifiers),
    /// The window took this size; whether it is maximized or full screen is asked next.
    Resized(window::Id, iced::Size),
    /// The window's size, whether it is maximized, and whether it is full screen.
    Sized(iced::Size, bool, bool),
    /// The user closes the window.
    CloseRequested(window::Id),
    Tick,
    DismissToast,
    Release(updates::Event),
}

/// A short note at the bottom of the window.
#[derive(Debug, Clone)]
pub struct Toast {
    pub text: String,
    pub error: bool,
    pub until: Instant,
}

#[derive(Debug)]
pub struct LivePing {
    pub ip: IpAddr,
    pub samples: VecDeque<Option<f32>>,
}

#[allow(clippy::struct_excessive_bools)] // independent switches of the window, not states
pub struct App {
    settings: Settings,
    system_scheme: Option<Scheme>,
    palette: Palette,
    theme: Theme,
    targets: String,
    parsed: Result<Targets, String>,
    networks: Networks,
    /// The targets are a network as the sidebar offers it, so they change with the network.
    following: bool,
    known: Known,
    ranges: Vec<Range>,
    history: Vec<Snapshot>,
    inventory: Inventory,
    results: Results,
    running: Option<iced::task::Handle>,
    selected: Option<IpAddr>,
    /// The port menu is open, so its hint stays hidden.
    ports_menu: bool,
    scan_options: bool,
    ping_fix: bool,
    label_draft: String,
    /// The label as stored when the host was selected, so only real edits are saved.
    label_original: String,
    /// Counts scans, so late events of a stopped scan are told apart.
    generation: u64,
    search: String,
    sort: Sort,
    /// The table's scroll offset and height, for drawing only the rows in view.
    scroll: (f32, f32),
    card: Option<Card>,
    range_name: String,
    ports_name: String,
    toast: Option<Toast>,
    live_ping: Option<LivePing>,
    updates: updates::Updates,
    /// The window's size, saved when it closes.
    geometry: Geometry,
}

impl std::fmt::Debug for App {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("App")
            .field("targets", &self.targets)
            .finish_non_exhaustive()
    }
}

impl App {
    fn new() -> (Self, Task<Message>) {
        let settings = Settings::load();
        let networks = networks::current();
        let (targets, following) = networks::initial(
            settings.last_targets.as_deref(),
            settings.last_was_network,
            &networks.local,
        );
        let card = (!settings.notice_read).then_some(Card::Notice);
        let palette = Palette::DARK;
        let mut app = Self {
            palette,
            theme: style::theme(palette),
            system_scheme: None,
            parsed: parse(&targets),
            targets,
            known: Known::detect(),
            networks,
            following,
            ranges: ranges::load(),
            history: history::load(),
            inventory: Inventory::load(),
            results: Results::default(),
            running: None,
            selected: None,
            ports_menu: false,
            scan_options: false,
            ping_fix: false,
            label_draft: String::new(),
            label_original: String::new(),
            generation: 0,
            search: String::new(),
            sort: Sort::default(),
            scroll: (0.0, 1200.0),
            card,
            range_name: String::new(),
            ports_name: String::new(),
            toast: None,
            live_ping: None,
            updates: updates::Updates::default(),
            geometry: Geometry::default(),
            settings,
        };
        app.restyle();
        let check = Task::done(Message::Release(updates::Event::Check { manual: false }));
        (app, Task::batch([check, operation::focus(TARGETS)]))
    }

    fn title(&self) -> String {
        match (self.results.running, self.results.past) {
            (true, _) => format!("Scanning {} — Hotaru", self.results.targets),
            (false, Some(_)) => format!("{} (past scan) — Hotaru", self.results.targets),
            _ => "Hotaru".to_owned(),
        }
    }

    fn theme(&self) -> Theme {
        self.theme.clone()
    }

    fn restyle(&mut self) {
        let scheme = match self.settings.appearance {
            Appearance::Dark => Scheme::Dark,
            Appearance::Light => Scheme::Light,
            Appearance::System => self.system_scheme.unwrap_or(Scheme::Dark),
        };
        if self.palette.scheme != scheme {
            self.palette = Palette::of(scheme);
            self.theme = style::theme(self.palette);
        }
    }

    fn subscription(&self) -> Subscription<Message> {
        let mut subscriptions = vec![
            Subscription::run(ipc::requests).map(Message::Ipc),
            Subscription::run(appearance::changes).map(Message::SystemScheme),
            Subscription::run(networks::changes).map(Message::NetworksChanged),
            window::resize_events().map(|(id, size)| Message::Resized(id, size)),
            window::close_requests().map(Message::CloseRequested),
            keyboard::listen().filter_map(|event| match event {
                keyboard::Event::KeyPressed { key, modifiers, .. } => {
                    Some(Message::Key(key, modifiers))
                }
                _ => None,
            }),
            iced::time::every(updates::TICK)
                .map(|_| Message::Release(updates::Event::Check { manual: false })),
        ];
        if self.results.running || self.toast.is_some() {
            subscriptions
                .push(iced::time::every(Duration::from_millis(500)).map(|_| Message::Tick));
        }
        if self.live_ping.is_some() {
            subscriptions
                .push(iced::time::every(Duration::from_secs(1)).map(|_| Message::PingTick));
        }
        Subscription::batch(subscriptions)
    }

    #[allow(clippy::too_many_lines)]
    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::TargetsEdited(text) => self.set_targets(text),
            Message::PortsMenu(open) => self.ports_menu = open,
            Message::PortsPicked(ports) => {
                self.ports_menu = false;
                self.settings.ports = ports;
                self.settings.save();
            }
            Message::CustomPortsEdited(text) => {
                self.settings.custom_ports = text;
                self.settings.save();
            }
            Message::PortsNameEdited(name) => self.ports_name = name,
            Message::SavePorts => self.save_ports(),
            Message::Scan => return self.scan(false),
            Message::ScanConfirmed => {
                self.card = None;
                return self.scan(true);
            }
            Message::Stop => self.stop(),
            Message::Scanned(generation, event) => {
                if generation != self.generation {
                    return Task::none();
                }
                let finished = matches!(event, ScanEvent::Finished { .. });
                self.results.apply(event);
                self.refresh_label();
                if finished {
                    self.running = None;
                    self.finished();
                }
            }
            Message::Select(ip) => self.select((self.selected != Some(ip)).then_some(ip)),
            Message::Deselect => self.select(None),
            Message::SortBy(key) => self.sort = self.sort.by(key),
            Message::Scrolled(viewport) => {
                self.scroll = (viewport.absolute_offset().y, viewport.bounds().height);
            }
            Message::Filter(filter) => {
                self.settings.filter = filter;
                self.settings.save();
            }
            Message::Search(text) => self.search = text,
            Message::ToggleSidebar => {
                self.settings.sidebar = !self.settings.sidebar;
                self.settings.save();
            }
            Message::UseNetwork(targets) => return self.update(Message::TargetsEdited(targets)),
            Message::NetworksChanged(networks) => self.networks_changed(networks, false),
            Message::RefreshNetworks => self.networks_changed(networks::current(), true),
            Message::UseRange(index) => {
                if let Some(range) = self.ranges.get(index) {
                    let text = range.targets.clone();
                    return self.update(Message::TargetsEdited(text));
                }
            }
            Message::RemoveRange(name) => {
                self.ranges = ranges::without(&self.ranges, &name);
                self.persist_ranges();
            }
            Message::ShowPast(index) => {
                let taken = self.history.get(index).map(|snapshot| snapshot.taken);
                if taken.is_some() && taken == self.results.past {
                    return self.update(Message::BackToLive);
                }
                if let Some(snapshot) = self.history.get(index).cloned() {
                    self.stop();
                    self.select(None);
                    self.results = Results::past(&snapshot, None);
                }
            }
            Message::CompareWith(index) => self.compare_with(index),
            Message::ClearHistory => {
                self.card = None;
                self.history = Vec::new();
                history::save(&self.history);
                if self.results.past.is_some() {
                    self.select(None);
                    self.results = Results::default();
                }
            }
            Message::BackToLive => {
                self.select(None);
                self.results = Results::default();
            }
            Message::ScanAgain => {
                if self.results.past.is_some() {
                    self.set_targets(self.results.targets.clone());
                    return self.scan(false);
                }
            }
            Message::RangeNameEdited(name) => self.range_name = name,
            Message::SaveRange => self.save_range(),
            Message::LabelEdited(text) => self.label_draft = text,
            Message::LabelSaved => self.save_label(),
            Message::Open(action) => {
                if let Err(error) = open::run(&action) {
                    self.notify(error, true);
                }
            }
            Message::Copy(text) => {
                self.notify(format!("Copied {text}"), false);
                return iced::clipboard::write(text);
            }
            Message::TogglePingFix => self.ping_fix = !self.ping_fix,
            Message::CopyPingFix => {
                self.notify("Copied the command".to_owned(), false);
                return iced::clipboard::write(hotaru_scan::probe::ALLOW_PINGS.to_owned());
            }
            Message::Wake(mac) => {
                let broadcast = self.broadcast_for(self.selected);
                return Task::perform(hotaru_scan::wol::wake(mac, broadcast), |sent| {
                    Message::Woke(sent.map_err(|error| error.to_string()))
                });
            }
            Message::Woke(result) => match result {
                Ok(()) => self.notify("Sent a Wake-on-LAN packet".to_owned(), false),
                Err(error) => self.notify(format!("Cannot wake: {error}"), true),
            },
            Message::ToggleLivePing => {
                self.live_ping = match (&self.live_ping, self.selected) {
                    (None, Some(ip)) => Some(LivePing {
                        ip,
                        samples: VecDeque::with_capacity(LIVE_PING_SAMPLES),
                    }),
                    _ => None,
                };
                if self.live_ping.is_some() {
                    return self.update(Message::PingTick);
                }
            }
            Message::PingTick => {
                if let Some(live) = &self.live_ping {
                    let ip = live.ip;
                    return Task::perform(ping_once(ip), move |rtt| Message::Pinged(ip, rtt));
                }
            }
            Message::Pinged(ip, rtt) => {
                if let Some(live) = self.live_ping.as_mut().filter(|live| live.ip == ip) {
                    if live.samples.len() == LIVE_PING_SAMPLES {
                        live.samples.pop_front();
                    }
                    live.samples.push_back(rtt);
                }
            }
            Message::Export(format) => {
                let name = format!("hotaru-scan.{}", format.extension());
                return Task::perform(
                    async move { portal::save_file("Export scan results", &name).await },
                    move |chosen| Message::ExportTo(format, chosen),
                );
            }
            Message::ExportTo(format, chosen) => match chosen {
                Ok(Some(path)) => match self.export(&path, format) {
                    Ok(()) => self.notify(format!("Saved {}", path.display()), false),
                    Err(error) => self.notify(error, true),
                },
                Ok(None) => {}
                Err(error) => self.notify(error, true),
            },
            Message::Show(card) => return self.show(card),
            Message::ScanOptions(open) => self.scan_options = open,
            Message::CloseCard => {
                if self.card == Some(Card::Notice) {
                    self.settings.notice_read = true;
                    self.settings.save();
                }
                self.card = None;
            }
            Message::Setting(setting) => {
                setting.apply(&mut self.settings);
                self.settings.save();
                self.restyle();
            }
            Message::Ipc(Request::Present(token)) => return raise(token),
            Message::Ipc(Request::Scan(targets)) => {
                self.set_targets(targets);
                return Task::batch([raise(None), self.scan(false)]);
            }
            Message::SystemScheme(scheme) => {
                self.system_scheme = Some(scheme);
                self.restyle();
            }
            Message::Key(key, modifiers) => return self.key(&key, modifiers),
            Message::Resized(id, size) => {
                return window::mode(id).then(move |mode| {
                    let fullscreen = mode == window::Mode::Fullscreen;
                    window::is_maximized(id)
                        .map(move |maximized| Message::Sized(size, maximized, fullscreen))
                });
            }
            Message::Sized(size, maximized, fullscreen) => {
                self.geometry
                    .resized(size.width, size.height, maximized, fullscreen);
            }
            Message::CloseRequested(id) => {
                self.geometry.save();
                return window::close(id);
            }
            Message::Tick => {
                if self
                    .toast
                    .as_ref()
                    .is_some_and(|toast| toast.until <= Instant::now())
                {
                    self.toast = None;
                }
            }
            Message::DismissToast => self.toast = None,
            Message::Release(event) => {
                return self
                    .updates
                    .update(event, self.settings.check_updates)
                    .map(Message::Release);
            }
        }
        Task::none()
    }

    fn set_targets(&mut self, text: String) {
        self.parsed = parse(&text);
        self.following = networks::is_network(&text, &self.networks.local);
        self.targets = text;
    }

    /// Lists the `networks` the machine is on now. When the targets were a network the machine
    /// left, they move to the default one. Only a refresh the user `asked` for says when nothing
    /// changed.
    fn networks_changed(&mut self, networks: Networks, asked: bool) {
        if networks == self.networks {
            if asked {
                self.notify("The networks are as listed.".to_owned(), false);
            }
            return;
        }
        self.networks = networks;
        let Some(targets) = networks::follow(&self.targets, self.following, &self.networks.local)
        else {
            return;
        };
        if let Some(network) = self.networks.local.first() {
            let note = format!("Now on {}: {targets}", network.interface);
            self.notify(note, false);
        }
        self.set_targets(targets);
    }

    fn scan(&mut self, confirmed: bool) -> Task<Message> {
        let targets = match &self.parsed {
            Ok(targets) => targets.clone(),
            Err(error) => {
                self.notify(error.clone(), true);
                return Task::none();
            }
        };
        let ports = match self.settings.port_set() {
            Ok(ports) => ports,
            Err(error) => {
                self.notify(error, true);
                return Task::none();
            }
        };
        if targets.is_large() && !confirmed {
            self.card = Some(Card::ConfirmLarge(targets.len()));
            return Task::none();
        }
        self.stop();
        self.select(None);
        let text = targets.to_string();
        let previous = history::previous(&self.history, &text).cloned();
        self.results = Results::new(text, self.settings.port_key(), previous);
        self.settings.last_targets = Some(self.targets.trim().to_owned());
        self.settings.last_was_network = self.following;
        self.settings.save();
        self.known = Known::detect();
        self.generation += 1;
        let generation = self.generation;
        let spec = ScanSpec {
            targets,
            ports,
            options: self.settings.scan.clone(),
        };
        let (task, handle) = Task::run(
            hotaru_scan::scan(spec, CancellationToken::new()),
            move |event| Message::Scanned(generation, event),
        )
        .abortable();
        self.running = Some(handle.abort_on_drop());
        task
    }

    fn stop(&mut self) {
        self.generation += 1;
        if self.running.take().is_some() && self.results.running {
            let elapsed = self
                .results
                .started
                .map(|started| started.elapsed())
                .unwrap_or_default();
            self.results.finish(elapsed, true);
        }
    }

    /// Shows the newer of the past scan on screen and `index`, compared with the older one.
    /// Only scans of the same targets are compared: elsewhere every host would seem new or gone.
    fn compare_with(&mut self, index: usize) {
        let Some(other) = self.history.get(index) else {
            return;
        };
        let Some(shown) = self
            .history
            .iter()
            .find(|snapshot| Some(snapshot.taken) == self.results.past)
        else {
            return;
        };
        if other.targets != shown.targets {
            return;
        }
        let results = if self.results.previous.as_ref().map(|s| s.taken) == Some(other.taken) {
            Results::past(shown, None)
        } else if other.taken < shown.taken {
            Results::past(shown, Some(other))
        } else {
            Results::past(other, Some(shown))
        };
        self.select(None);
        self.results = results;
    }

    /// Keeps the finished scan in the history and notes who was seen.
    fn finished(&mut self) {
        if self.results.cancelled {
            return;
        }
        let now = jiff::Timestamp::now().as_second();
        let snapshot = self.results.snapshot(now);
        self.history = history::with(&self.history, snapshot, self.settings.history);
        history::save(&self.history);
        self.inventory.saw(self.results.hosts.values(), now);
        self.inventory.save();
    }

    fn show(&mut self, card: Card) -> Task<Message> {
        let focus = match card {
            Card::SaveRange => {
                self.range_name = self
                    .ranges
                    .iter()
                    .find(|range| range.targets == self.targets.trim())
                    .map(|range| range.name.clone())
                    .unwrap_or_default();
                Some(cards::RANGE_NAME)
            }
            Card::SavePorts => {
                let key = self.settings.port_key();
                self.ports_name = self
                    .settings
                    .port_lists
                    .iter()
                    .find(|list| {
                        list.ports
                            .parse::<hotaru_scan::PortSet>()
                            .is_ok_and(|set| set.to_string() == key)
                    })
                    .map(|list| list.name.clone())
                    .unwrap_or_default();
                Some(cards::PORTS_NAME)
            }
            _ => None,
        };
        self.scan_options = false;
        self.card = Some(card);
        focus.map_or_else(Task::none, operation::focus)
    }

    fn select(&mut self, ip: Option<IpAddr>) {
        if self.selected != ip {
            self.save_label();
        }
        self.selected = ip;
        self.label_draft = self.stored_label();
        self.label_original.clone_from(&self.label_draft);
        if self
            .live_ping
            .as_ref()
            .is_some_and(|live| Some(live.ip) != ip)
        {
            self.live_ping = None;
        }
    }

    /// The label stored for the selected host, by its hardware address once that is known.
    fn stored_label(&self) -> String {
        self.selected
            .and_then(|ip| {
                let mac = self.results.hosts.get(&ip).and_then(|host| host.mac);
                self.inventory.label(ip, mac)
            })
            .unwrap_or_default()
            .to_owned()
    }

    /// Shows the stored label again when the host's hardware address arrived after it was
    /// selected, unless the user is editing it.
    fn refresh_label(&mut self) {
        if self.selected.is_some() && self.label_draft == self.label_original {
            self.label_draft = self.stored_label();
            self.label_original.clone_from(&self.label_draft);
        }
    }

    fn save_label(&mut self) {
        let Some(ip) = self.selected else {
            return;
        };
        let mac = self.results.hosts.get(&ip).and_then(|host| host.mac);
        let draft = self.label_draft.trim();
        if draft == self.label_original.trim() {
            return;
        }
        self.label_original = draft.to_owned();
        self.inventory
            .set_label(ip, mac, draft, jiff::Timestamp::now().as_second());
        self.inventory.save();
    }

    fn save_range(&mut self) {
        let name = self.range_name.trim().to_owned();
        if name.is_empty() || self.parsed.is_err() {
            return;
        }
        self.ranges = ranges::with(
            &self.ranges,
            Range {
                name: name.clone(),
                targets: self.targets.trim().to_owned(),
            },
        );
        self.persist_ranges();
        self.card = None;
        self.notify(format!("Saved “{name}”"), false);
    }

    fn save_ports(&mut self) {
        let name = self.ports_name.trim().to_owned();
        if name.is_empty() || self.settings.port_set().is_err() {
            return;
        }
        let ports = self.settings.port_key();
        self.settings.save_port_list(&name, &ports);
        self.settings.save();
        self.card = None;
        self.notify(format!("Saved “{name}”"), false);
    }

    fn persist_ranges(&mut self) {
        if let Err(error) = ranges::save(&self.ranges) {
            self.notify(error, true);
        }
    }

    /// Writes the rows in view to `path`.
    fn export(&self, path: &std::path::Path, format: Format) -> Result<(), String> {
        let rows: Vec<Row<'_>> = self
            .rows()
            .iter()
            .filter_map(|ip| self.results.hosts.get(ip))
            .map(|host| Row {
                host,
                label: self.inventory.label(host.ip, host.mac),
            })
            .collect();
        let cannot = |error: std::io::Error| format!("cannot write {}: {error}", path.display());
        let mut file = std::fs::File::create(path).map_err(cannot)?;
        export::write(&rows, format, &self.known, &mut file).map_err(cannot)
    }

    fn notify(&mut self, text: String, error: bool) {
        self.toast = Some(Toast {
            text,
            error,
            until: Instant::now() + Duration::from_secs(4),
        });
    }

    /// The broadcast address of the local network `ip` is on.
    fn broadcast_for(&self, ip: Option<IpAddr>) -> Option<Ipv4Addr> {
        let Some(IpAddr::V4(ip)) = ip else {
            return None;
        };
        self.networks.local.iter().find_map(|network| {
            let broadcast = hotaru_scan::wol::broadcast_of(network.address, network.prefix);
            (hotaru_scan::wol::broadcast_of(ip, network.prefix) == broadcast).then_some(broadcast)
        })
    }

    /// The rows the table shows now.
    fn rows(&self) -> Vec<IpAddr> {
        self.results.rows(
            self.settings.filter,
            &self.search,
            self.sort,
            &self.inventory,
        )
    }

    fn key(&mut self, key: &Key, modifiers: keyboard::Modifiers) -> Task<Message> {
        match key.as_ref() {
            Key::Named(Named::Escape) => {
                if self.scan_options {
                    self.scan_options = false;
                    return Task::none();
                }
                if self.card.is_some() {
                    return self.update(Message::CloseCard);
                }
                if self.results.running {
                    self.stop();
                } else {
                    self.select(None);
                }
            }
            Key::Named(Named::F5) => return self.scan(false),
            Key::Named(Named::F11) => return toggle_fullscreen(),
            Key::Named(Named::ArrowDown | Named::ArrowUp) if self.card.is_none() => {
                let down = matches!(key.as_ref(), Key::Named(Named::ArrowDown));
                self.step_selection(down);
            }
            Key::Character("f") if modifiers.command() => return operation::focus(SEARCH),
            Key::Character("l") if modifiers.command() => {
                return Task::batch([operation::focus(TARGETS), operation::select_all(TARGETS)]);
            }
            Key::Character("e") if modifiers.command() => {
                return self.update(Message::Export(Format::Csv));
            }
            Key::Character("c") if modifiers.command() => {
                if let Some(ip) = self.selected {
                    return self.update(Message::Copy(ip.to_string()));
                }
            }
            Key::Character(",") if modifiers.command() => self.card = Some(Card::Settings),
            // Closes like the window's close button, so its size is saved.
            Key::Character("q") if modifiers.command() => {
                return window::latest().and_then(|id| Task::done(Message::CloseRequested(id)));
            }
            _ => {}
        }
        Task::none()
    }

    fn step_selection(&mut self, down: bool) {
        let rows = self.rows();
        let current = self
            .selected
            .and_then(|ip| rows.iter().position(|row| *row == ip));
        let next = match current {
            Some(index) if down => rows.get(index + 1),
            Some(index) => index.checked_sub(1).and_then(|index| rows.get(index)),
            None => rows.first(),
        };
        if let Some(ip) = next.copied() {
            self.select(Some(ip));
        }
    }
}

fn parse(text: &str) -> Result<Targets, String> {
    Targets::parse(text).map_err(|error| error.to_string())
}

/// One ping, for the live view; `None` when it was lost.
async fn ping_once(ip: IpAddr) -> Option<f32> {
    let pinger = hotaru_scan::probe::Pinger::new();
    let ping = pinger.ping(ip, 1, Duration::from_secs(1)).await?;
    (ping.received > 0).then_some(ping.rtt_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clicking_the_selected_host_again_closes_its_details() {
        let (mut app, _) = App::new();
        let first = IpAddr::from([192, 168, 1, 1]);
        let second = IpAddr::from([192, 168, 1, 2]);
        let _ = app.update(Message::Select(first));
        assert_eq!(app.selected, Some(first));
        let _ = app.update(Message::Select(second));
        assert_eq!(app.selected, Some(second));
        let _ = app.update(Message::Select(second));
        assert_eq!(app.selected, None);
    }

    #[test]
    fn a_past_scan_can_be_scanned_again() {
        let (mut app, _) = App::new();
        app.history = vec![Snapshot {
            targets: "192.168.1.0/24".to_owned(),
            ports: "common".to_owned(),
            taken: 1,
            hosts: Vec::new(),
        }];
        let _ = app.update(Message::TargetsEdited("10.0.0.1".to_owned()));
        let _ = app.update(Message::ShowPast(0));
        let _ = app.update(Message::ScanAgain);
        assert_eq!(app.targets, "192.168.1.0/24");
        assert!(app.parsed.is_ok());
        assert!(app.results.running);
        assert_eq!(app.results.past, None);
        assert_eq!(app.results.targets, "192.168.1.0/24");
    }
}
