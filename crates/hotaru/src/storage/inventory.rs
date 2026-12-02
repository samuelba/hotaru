//! The devices Hotaru has met, by hardware address (or IP address when that is unknown): the
//! labels the user gave them and when they were first and last seen. Kept in
//! `~/.local/share/hotaru/devices.ron`.

use std::collections::BTreeMap;
use std::net::IpAddr;

use hotaru_scan::{Host, Mac};
use serde::{Deserialize, Serialize};

use crate::storage::{paths, store};

const FILE: &str = "devices.ron";

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Device {
    pub label: Option<String>,
    /// Seconds since the Unix epoch.
    pub first_seen: i64,
    pub last_seen: i64,
    pub last_ip: Option<IpAddr>,
    pub mac: Option<Mac>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Inventory(pub BTreeMap<String, Device>);

/// How a device is told apart: its hardware address, which outlives a DHCP lease, or else its
/// IP address.
pub fn key(ip: IpAddr, mac: Option<Mac>) -> String {
    match mac {
        Some(mac) if !mac.is_zero() => mac.to_string(),
        _ => ip.to_string(),
    }
}

impl Inventory {
    pub fn load() -> Self {
        paths::data(FILE)
            .and_then(|path| store::read(&path))
            .unwrap_or_default()
    }

    pub fn save(&self) {
        let Some(path) = paths::data(FILE) else {
            return;
        };
        if let Err(error) = store::save(&path, self) {
            tracing::warn!(%error, "device labels not saved");
        }
    }

    pub fn get(&self, ip: IpAddr, mac: Option<Mac>) -> Option<&Device> {
        self.0.get(&key(ip, mac))
    }

    pub fn label(&self, ip: IpAddr, mac: Option<Mac>) -> Option<&str> {
        self.get(ip, mac)?.label.as_deref()
    }

    /// Sets or, with an empty `label`, clears the label of a device.
    pub fn set_label(&mut self, ip: IpAddr, mac: Option<Mac>, label: &str, now: i64) {
        let device = self.0.entry(key(ip, mac)).or_insert_with(|| Device {
            first_seen: now,
            last_seen: now,
            last_ip: Some(ip),
            mac,
            ..Device::default()
        });
        let label = label.trim();
        device.label = (!label.is_empty()).then(|| label.to_owned());
    }

    /// Notes that the hosts that are up were seen at `now`.
    pub fn saw<'a>(&mut self, hosts: impl IntoIterator<Item = &'a Host>, now: i64) {
        for host in hosts.into_iter().filter(|host| host.alive) {
            let device = self
                .0
                .entry(key(host.ip, host.mac))
                .or_insert_with(|| Device {
                    first_seen: now,
                    ..Device::default()
                });
            device.last_seen = now;
            device.last_ip = Some(host.ip);
            device.mac = host.mac.or(device.mac);
        }
    }

    /// The hardware address last seen at `ip`, for waking a device that is off.
    pub fn mac_of(&self, ip: IpAddr) -> Option<Mac> {
        self.0
            .values()
            .filter(|device| device.last_ip == Some(ip))
            .max_by_key(|device| device.last_seen)
            .and_then(|device| device.mac)
    }
}

#[cfg(test)]
mod tests {
    use hotaru_scan::HostPatch;

    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, last])
    }

    #[test]
    fn inventories_saved_before_ipv6_still_load() {
        let saved = r#"({"aa:bb:cc:dd:ee:ff": (label: Some("NAS"), first_seen: 1, last_seen: 2, last_ip: Some("10.0.0.5"), mac: Some("aa:bb:cc:dd:ee:ff"))})"#;
        let inventory: Inventory = ron::from_str(saved).unwrap();
        let mac = "aa:bb:cc:dd:ee:ff".parse().ok();
        assert_eq!(inventory.label(ip(9), mac), Some("NAS"));
        assert_eq!(inventory.get(ip(9), mac).unwrap().last_ip, Some(ip(5)));
        let round_trip = ron::to_string(&inventory).unwrap();
        assert_eq!(ron::from_str::<Inventory>(&round_trip).unwrap(), inventory);
    }

    #[test]
    fn labels_follow_the_hardware_address() {
        let mac = Some(Mac([1, 2, 3, 4, 5, 6]));
        let mut inventory = Inventory::default();
        inventory.set_label(ip(5), mac, "  NAS ", 10);
        assert_eq!(inventory.label(ip(9), mac), Some("NAS"));
        assert_eq!(inventory.label(ip(5), None), None);
        inventory.set_label(ip(9), mac, "", 11);
        assert_eq!(inventory.label(ip(9), mac), None);
        inventory.set_label(ip(7), None, "Printer", 12);
        assert_eq!(inventory.label(ip(7), None), Some("Printer"));
    }

    #[test]
    fn sightings_keep_the_first_and_update_the_last() {
        let mut host = Host::new(ip(4));
        host.apply(HostPatch::Mac {
            mac: Mac([1, 1, 1, 1, 1, 1]),
            vendor: None,
        });
        let down = Host::new(ip(8));
        let mut inventory = Inventory::default();
        inventory.saw([&host, &down], 100);
        inventory.saw([&host], 200);
        let device = inventory.get(ip(4), host.mac).unwrap();
        assert_eq!((device.first_seen, device.last_seen), (100, 200));
        assert_eq!(inventory.0.len(), 1);
        assert_eq!(inventory.mac_of(ip(4)), host.mac);
        assert_eq!(inventory.mac_of(ip(8)), None);
    }

    #[test]
    fn records_round_trip() {
        let mut inventory = Inventory::default();
        inventory.set_label(ip(1), Some(Mac([9; 6])), "Router", 5);
        let text = ron::ser::to_string(&inventory).unwrap();
        assert_eq!(ron::from_str::<Inventory>(&text).unwrap(), inventory);
    }
}
