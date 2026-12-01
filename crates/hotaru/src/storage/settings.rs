//! What the user chose, kept in `~/.config/hotaru/settings.ron`. Every field has a default, so
//! a file from an older Hotaru still loads.

use hotaru_scan::{Options, PortSet, Preset};
use serde::{Deserialize, Serialize};

use crate::storage::{paths, store};

const FILE: &str = "settings.ron";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub scan: Options,
    pub ports: Ports,
    /// The custom port list, kept while a preset is picked.
    pub custom_ports: String,
    /// What was scanned last, to offer again.
    pub last_targets: Option<String>,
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
            last_targets: None,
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

    /// The ports to try, or why the custom list is wrong.
    pub fn port_set(&self) -> Result<PortSet, String> {
        match &self.ports {
            Ports::Preset(preset) => Ok(preset.ports()),
            Ports::Custom => self
                .custom_ports
                .parse()
                .map_err(|error| format!("{error}")),
        }
    }

    /// The ports as history keys them: a preset's key or the custom list.
    pub fn port_key(&self) -> String {
        match &self.ports {
            Ports::Preset(preset) => preset.key().to_owned(),
            Ports::Custom => self
                .custom_ports
                .parse::<PortSet>()
                .map_or_else(|_| self.custom_ports.clone(), |set| set.to_string()),
        }
    }
}

/// Which ports a scan tries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ports {
    Preset(Preset),
    Custom,
}

impl Ports {
    pub fn all() -> Vec<Ports> {
        Preset::ALL
            .into_iter()
            .map(Ports::Preset)
            .chain([Ports::Custom])
            .collect()
    }
}

impl std::fmt::Display for Ports {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Ports::Preset(preset @ (Preset::None | Preset::WellKnown)) => write!(f, "{preset}"),
            Ports::Preset(preset) => write!(f, "{preset} ({})", preset.ports().len()),
            Ports::Custom => f.write_str("Custom list…"),
        }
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
        assert_eq!(Ports::Preset(Preset::Quick).to_string(), "Quick check (6)");
        assert_eq!(Ports::Preset(Preset::None).to_string(), "No port scan");
        assert_eq!(Ports::Preset(Preset::WellKnown).to_string(), "Ports 1–1024");
    }
}
