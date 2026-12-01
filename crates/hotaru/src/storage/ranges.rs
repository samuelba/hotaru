//! Saved target lists, kept in `~/.config/hotaru/ranges.ron`.

use serde::{Deserialize, Serialize};

use crate::storage::{paths, store};

const FILE: &str = "ranges.ron";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Range {
    pub name: String,
    pub targets: String,
}

pub fn load() -> Vec<Range> {
    paths::config(FILE)
        .and_then(|path| store::read(&path))
        .unwrap_or_default()
}

pub fn save(ranges: &[Range]) -> Result<(), String> {
    let path = paths::config(FILE).ok_or("cannot find the config folder")?;
    store::save(&path, &ranges)
}

/// `ranges` with `range` added, or replacing the one with the same targets or name.
pub fn with(ranges: &[Range], range: Range) -> Vec<Range> {
    let mut ranges: Vec<Range> = ranges
        .iter()
        .filter(|kept| kept.targets != range.targets && kept.name != range.name)
        .cloned()
        .collect();
    ranges.push(range);
    ranges
}

/// `ranges` without the one named `name`.
pub fn without(ranges: &[Range], name: &str) -> Vec<Range> {
    ranges
        .iter()
        .filter(|range| range.name != name)
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(name: &str, targets: &str) -> Range {
        Range {
            name: name.to_owned(),
            targets: targets.to_owned(),
        }
    }

    #[test]
    fn saving_the_same_targets_renames_them() {
        let ranges = vec![range("Home", "192.168.1.0/24"), range("Lab", "10.0.0.0/24")];
        let renamed = with(&ranges, range("LAN", "192.168.1.0/24"));
        assert_eq!(
            renamed,
            [range("Lab", "10.0.0.0/24"), range("LAN", "192.168.1.0/24")]
        );
        let moved = with(&ranges, range("Lab", "10.0.1.0/24"));
        assert_eq!(
            moved,
            [range("Home", "192.168.1.0/24"), range("Lab", "10.0.1.0/24")]
        );
        assert_eq!(without(&ranges, "Home"), [range("Lab", "10.0.0.0/24")]);
    }

    #[test]
    fn nothing_saved_is_no_ranges() {
        assert!(load().is_empty());
        assert!(save(&[]).is_err());
    }
}
