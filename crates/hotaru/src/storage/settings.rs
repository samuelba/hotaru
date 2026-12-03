//! What the user chose, kept in `~/.config/hotaru/settings.ron`. Every field has a default, so
//! a file from an older Hotaru still loads.

use hotaru_scan::{Options, PortSet, Preset};
use serde::{Deserialize, Serialize};

use crate::storage::{paths, store};

const FILE: &str = "settings.ron";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[allow(clippy::struct_excessive_bools)] // independent choices of the user, not states
pub struct Settings {
    pub scan: Options,
    pub ports: Ports,
    /// The custom port list, kept while a preset is picked.
    pub custom_ports: String,
    /// Port lists the user named, offered beside the presets.
    pub port_lists: Vec<PortList>,
    /// What was scanned last, to offer again.
    pub last_targets: Option<String>,
    /// The last targets were a network of this machine, to be replaced when it is on another.
    pub last_was_network: bool,
    pub columns: Vec<Column>,
    pub filter: Filter,
    pub appearance: Appearance,
    pub check_updates: bool,
    /// How many past scans to keep.
    pub history: usize,
    pub openers: Vec<Opener>,
    pub sidebar: bool,
    /// The note about scanning only networks one may scan was read.
    pub notice_read: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            scan: Options::default(),
            ports: Ports::Preset(Preset::Common),
            custom_ports: "22,80,443".to_owned(),
            port_lists: Vec::new(),
            last_targets: None,
            last_was_network: false,
            columns: Column::DEFAULT.to_vec(),
            filter: Filter::Alive,
            appearance: Appearance::System,
            check_updates: true,
            history: 100,
            openers: Vec::new(),
            sidebar: true,
            notice_read: false,
        }
    }
}

impl Settings {
    pub fn load() -> Self {
        paths::config(FILE)
            .and_then(|path| store::read(&path))
            .unwrap_or_default()
    }

    pub fn save(&self) {
        let Some(path) = paths::config(FILE) else {
            return;
        };
        if let Err(error) = store::save(&path, self) {
            tracing::warn!(%error, "settings not saved");
        }
    }

    /// The ports to try, or why the list is wrong.
    pub fn port_set(&self) -> Result<PortSet, String> {
        match &self.ports {
            Ports::Preset(preset) => Ok(preset.ports()),
            Ports::Saved(name) => self
                .port_list(name)
                .ok_or_else(|| format!("no saved port list named “{name}”"))
                .and_then(|list| parse_ports(&list.ports)),
            Ports::Custom => parse_ports(&self.custom_ports),
        }
    }

    /// The ports as history keys them: a preset's key or the list itself.
    pub fn port_key(&self) -> String {
        match &self.ports {
            Ports::Preset(preset) => preset.key().to_owned(),
            Ports::Saved(_) | Ports::Custom => self
                .port_set()
                .map_or_else(|_| self.custom_ports.clone(), |set| set.to_string()),
        }
    }

    pub fn port_list(&self, name: &str) -> Option<&PortList> {
        self.port_lists.iter().find(|list| list.name == name)
    }

    /// What the port menu offers: the presets, the saved lists, then a custom list.
    pub fn port_choices(&self) -> Vec<PortChoice> {
        let presets = Preset::ALL.into_iter().map(Ports::Preset);
        let saved = self
            .port_lists
            .iter()
            .map(|list| Ports::Saved(list.name.clone()));
        presets
            .chain(saved)
            .chain([Ports::Custom])
            .map(|ports| PortChoice {
                label: self.port_label(&ports),
                ports,
            })
            .collect()
    }

    pub fn port_label(&self, ports: &Ports) -> String {
        match ports {
            Ports::Preset(preset @ (Preset::None | Preset::WellKnown)) => preset.to_string(),
            Ports::Preset(preset) => format!("{preset} ({})", preset.ports().len()),
            Ports::Saved(name) => match self.port_list(name).map(|list| parse_ports(&list.ports)) {
                Some(Ok(set)) => format!("{name} ({})", set.len()),
                _ => name.clone(),
            },
            Ports::Custom => "Custom list…".to_owned(),
        }
    }

    /// Keeps `ports` as `name`, replacing a list with the same name or the same ports, and
    /// picks it.
    pub fn save_port_list(&mut self, name: &str, ports: &str) {
        let set = parse_ports(ports).ok();
        let same = |list: &PortList| {
            list.name == name || (set.is_some() && parse_ports(&list.ports).ok() == set)
        };
        let list = PortList {
            name: name.to_owned(),
            ports: ports.to_owned(),
        };
        self.port_lists = self
            .port_lists
            .iter()
            .filter(|kept| !same(kept))
            .cloned()
            .chain([list])
            .collect();
        self.ports = Ports::Saved(name.to_owned());
    }

    /// Adds a list to fill in, named so it does not clash with the others.
    pub fn add_port_list(&mut self) {
        let name = (1..=self.port_lists.len() + 1)
            .map(|number| match number {
                1 => "Port list".to_owned(),
                _ => format!("Port list {number}"),
            })
            .find(|name| self.port_list(name).is_none())
            .unwrap_or_default();
        self.port_lists.push(PortList {
            name,
            ports: "22,80,443".to_owned(),
        });
    }

    /// Renames a saved list, keeping it picked if it was.
    pub fn rename_port_list(&mut self, index: usize, name: String) {
        let Some(list) = self.port_lists.get_mut(index) else {
            return;
        };
        if self.ports == Ports::Saved(list.name.clone()) {
            self.ports = Ports::Saved(name.clone());
        }
        list.name = name;
    }

    /// Removes a saved list. If it was picked, its ports stay on as the custom list.
    pub fn remove_port_list(&mut self, index: usize) {
        if index >= self.port_lists.len() {
            return;
        }
        let list = self.port_lists.remove(index);
        if self.ports == Ports::Saved(list.name.clone()) && self.port_list(&list.name).is_none() {
            self.ports = Ports::Custom;
            self.custom_ports = list.ports;
        }
    }
}

fn parse_ports(text: &str) -> Result<PortSet, String> {
    text.parse().map_err(|error| format!("{error}"))
}

/// Which ports a scan tries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ports {
    Preset(Preset),
    /// A saved list, by its name.
    Saved(String),
    Custom,
}

/// A port list the user named, such as `Printers` for `515,631,9100`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortList {
    pub name: String,
    pub ports: String,
}

/// An entry of the port menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortChoice {
    pub ports: Ports,
    pub label: String,
}

impl std::fmt::Display for PortChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.label)
    }
}

/// Which rows the table shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Filter {
    All,
    Alive,
    OpenPorts,
    Changed,
}

impl Filter {
    pub const ALL: [Filter; 4] = [
        Filter::Alive,
        Filter::OpenPorts,
        Filter::Changed,
        Filter::All,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Filter::All => "All",
            Filter::Alive => "Up",
            Filter::OpenPorts => "Open ports",
            Filter::Changed => "Changed",
        }
    }
}

/// A column of the results table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Column {
    Name,
    Mac,
    Vendor,
    Kind,
    Ping,
    Ttl,
    Ports,
    Services,
    Hostname,
    Model,
}

impl Column {
    /// Shown unless the user picks others. The address always comes first.
    pub const DEFAULT: [Column; 6] = [
        Column::Name,
        Column::Vendor,
        Column::Mac,
        Column::Ping,
        Column::Ports,
        Column::Services,
    ];
    pub const ALL: [Column; 10] = [
        Column::Name,
        Column::Hostname,
        Column::Kind,
        Column::Vendor,
        Column::Model,
        Column::Mac,
        Column::Ping,
        Column::Ttl,
        Column::Ports,
        Column::Services,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Column::Name => "Name",
            Column::Mac => "MAC",
            Column::Vendor => "Vendor",
            Column::Kind => "Type",
            Column::Ping => "Ping",
            Column::Ttl => "TTL",
            Column::Ports => "Open ports",
            Column::Services => "Services",
            Column::Hostname => "DNS name",
            Column::Model => "Model",
        }
    }

    /// A fixed width for columns whose content has a known size.
    pub fn fixed(self) -> Option<f32> {
        match self {
            Column::Mac => Some(138.0),
            Column::Ping => Some(86.0),
            Column::Ttl => Some(40.0),
            Column::Kind => Some(112.0),
            _ => None,
        }
    }

    /// The share of the width this column takes.
    pub fn portion(self) -> u16 {
        match self {
            Column::Ping | Column::Ttl => 2,
            Column::Mac | Column::Kind => 3,
            Column::Vendor | Column::Ports | Column::Hostname | Column::Model => 4,
            Column::Name | Column::Services => 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Appearance {
    #[default]
    System,
    Light,
    Dark,
}

/// A command of the user's own for a host, such as `remmina -c rdp://{ip}`. `{ip}`,
/// `{hostname}`, `{mac}` and `{port}` are filled in per argument; nothing goes through a shell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Opener {
    pub name: String,
    pub command: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_files_load_with_defaults_for_what_is_new() {
        let settings: Settings = ron::from_str("(check_updates: false)").unwrap();
        assert!(!settings.check_updates);
        assert_eq!(settings.columns, Column::DEFAULT);
        assert_eq!(settings.scan, Options::default());
    }

    #[test]
    fn settings_round_trip() {
        let settings = Settings {
            ports: Ports::Custom,
            openers: vec![Opener {
                name: "Remmina".to_owned(),
                command: "remmina -c rdp://{ip}".to_owned(),
            }],
            ..Settings::default()
        };
        let text = ron::ser::to_string(&settings).unwrap();
        assert_eq!(ron::from_str::<Settings>(&text).unwrap(), settings);
    }

    #[test]
    fn port_sets_follow_the_choice() {
        let mut settings = Settings::default();
        assert_eq!(settings.port_set().unwrap(), Preset::Common.ports());
        assert_eq!(settings.port_key(), "common");
        settings.ports = Ports::Custom;
        settings.custom_ports = "80, 22".to_owned();
        assert_eq!(settings.port_set().unwrap().to_string(), "22,80");
        assert_eq!(settings.port_key(), "22,80");
        settings.custom_ports = "nope".to_owned();
        assert!(settings.port_set().is_err());
        let label = |ports| settings.port_label(&ports);
        assert_eq!(label(Ports::Preset(Preset::Quick)), "Quick check (6)");
        assert_eq!(label(Ports::Preset(Preset::None)), "No port scan");
        assert_eq!(label(Ports::Preset(Preset::WellKnown)), "Ports 1–1024");
    }

    #[test]
    fn saved_port_lists_are_offered_and_picked() {
        let mut settings = Settings::default();
        settings.save_port_list("Printers", "9100, 631,515");
        assert_eq!(settings.ports, Ports::Saved("Printers".to_owned()));
        assert_eq!(settings.port_set().unwrap().to_string(), "515,631,9100");
        assert_eq!(settings.port_key(), "515,631,9100");
        let labels: Vec<String> = settings
            .port_choices()
            .into_iter()
            .map(|choice| choice.label)
            .collect();
        assert_eq!(labels[labels.len() - 2..], ["Printers (3)", "Custom list…"]);
    }

    #[test]
    fn saving_the_same_name_or_ports_replaces_the_list() {
        let mut settings = Settings::default();
        settings.save_port_list("Printers", "515,631,9100");
        settings.save_port_list("Web", "80,443");
        settings.save_port_list("Print", "9100,631,515");
        settings.save_port_list("Web", "80,443,8080");
        let names: Vec<&str> = settings
            .port_lists
            .iter()
            .map(|list| list.name.as_str())
            .collect();
        assert_eq!(names, ["Print", "Web"]);
        assert_eq!(settings.port_list("Web").unwrap().ports, "80,443,8080");
    }

    #[test]
    fn renaming_or_removing_a_picked_list_keeps_its_ports() {
        let mut settings = Settings::default();
        settings.save_port_list("Printers", "515,631,9100");
        settings.rename_port_list(0, "Print".to_owned());
        assert_eq!(settings.ports, Ports::Saved("Print".to_owned()));
        assert!(settings.port_set().is_ok());
        settings.rename_port_list(4, "Nothing".to_owned());
        settings.remove_port_list(4);
        settings.remove_port_list(0);
        assert!(settings.port_lists.is_empty());
        assert_eq!(settings.ports, Ports::Custom);
        assert_eq!(settings.custom_ports, "515,631,9100");
        settings.ports = Ports::Saved("Gone".to_owned());
        assert!(settings.port_set().is_err());
    }
}
