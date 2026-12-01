//! Past scans, newest last, kept in `~/.local/state/hotaru/history.json`.

use hotaru_scan::history::Snapshot;

use crate::storage::{paths, store};

const FILE: &str = "history.json";

pub fn load() -> Vec<Snapshot> {
    let Some(path) = paths::state(FILE) else {
        return Vec::new();
    };
    match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|error| {
            tracing::warn!(%error, "the scan history is unreadable; starting afresh");
            Vec::new()
        }),
        Err(_) => Vec::new(),
    }
}

pub fn save(history: &[Snapshot]) {
    let Some(path) = paths::state(FILE) else {
        return;
    };
    let written = serde_json::to_vec(history)
        .map_err(std::io::Error::other)
        .and_then(|bytes| store::write(&path, bytes));
    if let Err(error) = written {
        tracing::warn!(%error, "scan history not saved");
    }
}

/// `history` with `snapshot` added at the end, keeping at most `keep` scans.
pub fn with(history: &[Snapshot], snapshot: Snapshot, keep: usize) -> Vec<Snapshot> {
    let mut history = history.to_vec();
    history.push(snapshot);
    let excess = history.len().saturating_sub(keep.max(1));
    history.drain(..excess);
    history
}

/// The latest scan of the same targets.
pub fn previous<'a>(history: &'a [Snapshot], targets: &str) -> Option<&'a Snapshot> {
    history
        .iter()
        .rev()
        .find(|snapshot| snapshot.targets == targets)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(targets: &str, taken: i64) -> Snapshot {
        Snapshot {
            targets: targets.to_owned(),
            ports: "common".to_owned(),
            taken,
            hosts: Vec::new(),
        }
    }

    #[test]
    fn history_keeps_the_newest() {
        let history = [snapshot("a", 1), snapshot("b", 2)];
        let kept = with(&history, snapshot("a", 3), 2);
        assert_eq!(kept.iter().map(|s| s.taken).collect::<Vec<_>>(), [2, 3]);
        assert_eq!(previous(&kept, "a").unwrap().taken, 3);
        assert_eq!(previous(&kept, "c"), None);
        assert!(load().is_empty());
    }
}
