mod app;
mod cli;
mod desktop;
mod privileges;
mod runtime;
mod storage;
mod update;

use clap::Parser as _;

use cli::{Cli, Command};

pub const APP_ID: &str = "dev.samuelba.Hotaru";

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    if privileges::is_helper() {
        return privileges::serve_pings();
    }
    privileges::drop_for_main()?;
    match Cli::parse().command {
        None => open(),
        Some(Command::Scan(args)) => cli::scan::run(&args),
        Some(Command::Ranges(command)) => cli::scan::ranges(command),
        Some(Command::Networks) => {
            cli::scan::networks();
            Ok(())
        }
        Some(Command::Wake { mac, broadcast }) => cli::scan::wake(&mac, broadcast),
        Some(Command::SelfUpdate) => update::run(),
    }
}

/// Raises the running window, or opens one.
fn open() -> anyhow::Result<()> {
    let token = desktop::activation::from_env();
    if runtime::block_on(desktop::ipc::hand_over(None, token.as_deref()))? {
        return Ok(());
    }
    app::run(token).map_err(anyhow::Error::from)
}
