//! The window's size when it was last closed, kept in `~/.local/state/hotaru/window.ron`, so the
//! next launch opens it the same. Only the size: on Wayland the compositor places windows.

use serde::{Deserialize, Serialize};

use crate::storage::{paths, store};

const FILE: &str = "window.ron";

/// The size of the window in logical pixels when it is not maximized, and whether it was
/// maximized. Leaving the maximized state goes back to that size.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Geometry {
    pub width: f32,
    pub height: f32,
    pub maximized: bool,
}

impl Default for Geometry {
    fn default() -> Self {
        Self {
            width: 1280.0,
            height: 800.0,
            maximized: false,
        }
    }
}

impl Geometry {
    pub fn load() -> Self {
        paths::state(FILE)
            .and_then(|path| store::read(&path))
            .unwrap_or_default()
    }

    pub fn save(&self) {
        let Some(path) = paths::state(FILE) else {
            return;
        };
        if let Err(error) = store::save(&path, self) {
            tracing::warn!(%error, "window size not saved");
        }
    }

    /// Takes in that the window is now `width` × `height`. A maximized window keeps the size it
    /// had before, to go back to; a size of nothing, as a minimized window may report, is ignored.
    /// A full-screen window changes nothing: leaving full screen goes back to how it was, and the
    /// next launch opens it that way.
    pub fn resized(&mut self, width: f32, height: f32, maximized: bool, fullscreen: bool) {
        if fullscreen {
            return;
        }
        self.maximized = maximized;
        if !maximized && width >= 1.0 && height >= 1.0 {
            self.width = width;
            self.height = height;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_maximized_window_keeps_the_size_to_go_back_to() {
        let mut geometry = Geometry::default();
        geometry.resized(1000.0, 700.0, false, false);
        geometry.resized(2560.0, 1440.0, true, false);
        assert_eq!(
            geometry,
            Geometry {
                width: 1000.0,
                height: 700.0,
                maximized: true
            }
        );
        geometry.resized(1000.0, 700.0, false, false);
        assert!(!geometry.maximized);
    }

    #[test]
    fn full_screen_keeps_the_window_as_it_was() {
        let mut geometry = Geometry::default();
        geometry.resized(1000.0, 700.0, true, false);
        let before = geometry;
        geometry.resized(2560.0, 1440.0, false, true);
        assert_eq!(geometry, before);
    }

    #[test]
    fn empty_sizes_are_ignored() {
        let mut geometry = Geometry::default();
        geometry.resized(0.0, 0.0, false, false);
        assert_eq!(geometry, Geometry::default());
    }

    #[test]
    fn files_round_trip_and_partial_ones_load() {
        let geometry = Geometry {
            width: 1100.0,
            height: 650.0,
            maximized: true,
        };
        let text = ron::ser::to_string(&geometry).unwrap();
        assert_eq!(ron::from_str::<Geometry>(&text).unwrap(), geometry);
        let partial: Geometry = ron::from_str("(width: 900.0)").unwrap();
        assert!((partial.width - 900.0).abs() < f32::EPSILON);
        assert_eq!(partial.height, Geometry::default().height);
    }
}
