//! `hotaru self-update`: installs the latest release after checking that its checksums are
//! signed by the release key, the same way the install script does when minisign is installed.

use hotaru_update::{self as release, InstallKind};

pub fn run() -> anyhow::Result<()> {
    match release::install_kind(crate::desktop::launch::exe().ok().as_deref()) {
        InstallKind::Script { .. } => {}
        InstallKind::Repository { command } => {
            anyhow::bail!("Hotaru came from its package; update it with: {command}")
        }
        InstallKind::Other => anyhow::bail!(
            "Hotaru was not installed with the install script; update it the way it was installed"
        ),
    }
    let Some(latest) = release::check_blocking()? else {
        println!("Hotaru {} is the latest version.", release::CURRENT_VERSION);
        return Ok(());
    };
    println!(
        "Updating Hotaru {} → {}",
        release::CURRENT_VERSION,
        latest.version
    );
    release::install_blocking(&latest.version, true)?;
    Ok(())
}
