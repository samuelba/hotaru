//! Where Hotaru keeps its own files. Tests get no folders, so they never read or change what the
//! user's Hotaru keeps.

use std::path::{Path, PathBuf};

use directories::BaseDirs;

/// `~/.config/hotaru/<name>`: what the user chose.
pub fn config(name: &str) -> Option<PathBuf> {
    dirs().map(|dirs| dirs.config_dir().join("hotaru").join(name))
}

/// `~/.local/state/hotaru/<name>`: what Hotaru remembers from one run to the next.
pub fn state(name: &str) -> Option<PathBuf> {
    let dirs = dirs()?;
    let state = dirs
        .state_dir()
        .map_or_else(|| dirs.data_local_dir().to_path_buf(), Path::to_path_buf);
    Some(state.join("hotaru").join(name))
}

/// `~/.local/share/hotaru/<name>`: what the user taught Hotaru, such as device labels.
pub fn data(name: &str) -> Option<PathBuf> {
    dirs().map(|dirs| dirs.data_dir().join("hotaru").join(name))
}

fn dirs() -> Option<BaseDirs> {
    if cfg!(test) {
        return None;
    }
    BaseDirs::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tests_get_no_folders() {
        assert_eq!(config("settings.ron"), None);
        assert_eq!(state("history.json"), None);
        assert_eq!(data("devices.ron"), None);
    }
}
