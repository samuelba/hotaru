//! Looking for a newer release once a day, and installing it when Hotaru was installed by the
//! install script.

use std::sync::LazyLock;
use std::time::{Duration, SystemTime};

use hotaru_ui::Palette;
use hotaru_ui::icon::Icon;
use hotaru_ui::widget::primary_button;
use hotaru_update::{self as release, InstallKind, Release};
use iced::{Element, Task};

use crate::desktop::{launch, open};
use crate::storage::{paths, store, updates};

const CHECKED_FILE: &str = "update-checked";
/// How often the app wakes up to see whether a daily check is due.
pub const TICK: Duration = Duration::from_secs(60 * 60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Look for a release; `manual` when the user asked.
    Check {
        manual: bool,
    },
    Checked {
        found: Result<Option<Release>, String>,
        manual: bool,
    },
    Install,
    Installed(Result<(), String>),
    Restart,
    Notes,
    Skip,
    Dismiss,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum State {
    #[default]
    Quiet,
    Checking,
    UpToDate,
    Available(Release),
    Installing(Release),
    Installed(Release),
    Failed(String),
}

/// How a newer release gets in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// Hotaru replaces itself, as the install script would.
    Install,
    /// The package manager updates it, with this command.
    PackageManager(&'static str),
    /// Only the release page helps.
    Download,
}

static WAY: LazyLock<Way> =
    LazyLock::new(
        || match release::install_kind(launch::exe().ok().as_deref()) {
            InstallKind::Script { .. } => Way::Install,
            InstallKind::Repository { command } => Way::PackageManager(command),
            InstallKind::Other => Way::Download,
        },
    );

/// The button that brings a newer release in: it installs it, copies the package manager's
/// command, or opens the release page.
pub fn update_button(palette: Palette) -> Element<'static, super::Message> {
    let (label, message) = match *WAY {
        Way::Install => ("Update", super::Message::Release(Event::Install)),
        Way::PackageManager(command) => (
            "Copy the update command",
            super::Message::Copy(command.to_owned()),
        ),
        Way::Download => ("Download", super::Message::Release(Event::Install)),
    };
    primary_button(Icon::Export, label, palette, message)
}

#[derive(Debug, Default)]
pub struct Updates {
    pub state: State,
    /// The banner over the results shows the state.
    pub shown: bool,
}

impl Updates {
    pub fn update(&mut self, event: Event, enabled: bool) -> Task<Event> {
        match event {
            Event::Check { manual } => {
                if !manual && (!enabled || !release::due(last_check(), SystemTime::now())) {
                    return Task::none();
                }
                if manual {
                    self.state = State::Checking;
                }
                Task::perform(release::check(), move |found| Event::Checked {
                    found: found.map_err(|error| error.to_string()),
                    manual,
                })
            }
            Event::Checked { found, manual } => {
                remember_check();
                match found {
                    Ok(Some(found)) if manual || updates::wanted(&found.version) => {
                        self.state = State::Available(found);
                        self.shown = true;
                    }
                    Ok(_) => {
                        if manual {
                            self.state = State::UpToDate;
                        }
                    }
                    Err(error) => {
                        tracing::info!(%error, "cannot look for updates");
                        if manual {
                            self.state = State::Failed(error);
                        }
                    }
                }
                Task::none()
            }
            Event::Install => {
                let State::Available(found) = &self.state else {
                    return Task::none();
                };
                let found = found.clone();
                match *WAY {
                    Way::Install => {}
                    Way::Download => {
                        let _ = open::url(&found.url);
                        return Task::none();
                    }
                    Way::PackageManager(_) => return Task::none(),
                }
                self.state = State::Installing(found.clone());
                Task::perform(release::install(found.version), |installed| {
                    Event::Installed(installed.map_err(|error| error.to_string()))
                })
            }
            Event::Installed(result) => {
                self.state = match (result, std::mem::take(&mut self.state)) {
                    (Ok(()), State::Installing(found)) => State::Installed(found),
                    (Err(error), _) => State::Failed(error),
                    (Ok(()), other) => other,
                };
                self.shown = true;
                Task::none()
            }
            Event::Restart => {
                let error = launch::restart();
                self.state = State::Failed(format!("cannot restart: {error}"));
                Task::none()
            }
            Event::Notes => {
                if let State::Available(found) | State::Installed(found) = &self.state {
                    let _ = open::url(&found.url);
                }
                Task::none()
            }
            Event::Skip => {
                if let State::Available(found) = &self.state {
                    updates::skip(&found.version);
                }
                self.shown = false;
                Task::none()
            }
            Event::Dismiss => {
                self.shown = false;
                Task::none()
            }
        }
    }

    /// One line for the about card.
    pub fn status(&self) -> String {
        match &self.state {
            State::Quiet => format!("Version {}", release::CURRENT_VERSION),
            State::Checking => "Looking for updates…".to_owned(),
            State::UpToDate => format!("Hotaru {} is up to date", release::CURRENT_VERSION),
            State::Available(found) => match *WAY {
                Way::PackageManager(_) => format!(
                    "Hotaru {} is available from your package manager",
                    found.version
                ),
                _ => format!("Hotaru {} is available", found.version),
            },
            State::Installing(found) => format!("Installing Hotaru {}…", found.version),
            State::Installed(found) => {
                format!("Hotaru {} is installed: restart to use it", found.version)
            }
            State::Failed(error) => format!("The update failed: {error}"),
        }
    }
}

fn last_check() -> Option<SystemTime> {
    let path = paths::state(CHECKED_FILE)?;
    let seconds: u64 = std::fs::read_to_string(path).ok()?.trim().parse().ok()?;
    Some(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds))
}

fn remember_check() {
    let Some(path) = paths::state(CHECKED_FILE) else {
        return;
    };
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    if let Err(error) = store::write(&path, now.to_string()) {
        tracing::debug!(%error, "cannot remember the update check");
    }
}

#[cfg(test)]
mod tests {
    use semver::Version;

    use super::*;

    fn found() -> Release {
        Release {
            version: Version::new(9, 0, 0),
            url: "https://github.com/samuelba/hotaru/releases/tag/v9.0.0".to_owned(),
        }
    }

    #[test]
    fn a_manual_check_tells_what_it_found() {
        let mut updates = Updates::default();
        let _ = updates.update(
            Event::Checked {
                found: Ok(None),
                manual: true,
            },
            true,
        );
        assert_eq!(updates.state, State::UpToDate);
        let _ = updates.update(
            Event::Checked {
                found: Ok(Some(found())),
                manual: true,
            },
            true,
        );
        assert_eq!(updates.state, State::Available(found()));
        assert!(updates.shown);
        assert!(updates.status().contains("9.0.0"));
    }

    #[test]
    fn quiet_checks_keep_failures_to_themselves() {
        let mut updates = Updates::default();
        let _ = updates.update(
            Event::Checked {
                found: Err("offline".to_owned()),
                manual: false,
            },
            true,
        );
        assert_eq!(updates.state, State::Quiet);
        let _ = updates.update(Event::Dismiss, true);
        assert!(!updates.shown);
    }

    #[test]
    fn an_installed_update_asks_for_a_restart() {
        let mut updates = Updates {
            state: State::Installing(found()),
            shown: false,
        };
        let _ = updates.update(Event::Installed(Ok(())), true);
        assert_eq!(updates.state, State::Installed(found()));
        let _ = updates.update(Event::Installed(Err("checksum".to_owned())), true);
        assert_eq!(updates.state, State::Failed("checksum".to_owned()));
    }
}
