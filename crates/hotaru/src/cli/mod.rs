//! The command line: with no command Hotaru opens its window.

pub mod scan;

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(
    name = "hotaru",
    version,
    about = "Find the devices on your network.",
    long_about = "Find the devices on your network: who is there, what they are called, which \
                  ports they have open and what runs behind them.\n\nWith no command, Hotaru \
                  opens its window."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Scan addresses, ranges or subnets and print what answered.
    Scan(ScanArgs),
    /// The saved ranges.
    #[command(subcommand)]
    Ranges(Ranges),
    /// Wake a device with a Wake-on-LAN magic packet.
    Wake {
        /// Its hardware address, like aa:bb:cc:dd:ee:ff.
        mac: String,
        /// The broadcast address to send to [default: 255.255.255.255].
        #[arg(long)]
        broadcast: Option<std::net::Ipv4Addr>,
    },
    /// List this machine's networks.
    Networks,
    /// Install the latest release, if Hotaru was installed with the install script.
    SelfUpdate,
}

#[derive(Debug, Subcommand)]
pub enum Ranges {
    /// List the saved ranges.
    List,
    /// Save targets under a name.
    Add { name: String, targets: String },
    /// Forget a saved range.
    Remove { name: String },
}

#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct ScanArgs {
    /// Addresses, ranges, subnets, host names or the name of a saved range, such as
    /// `192.168.1.0/24`, `10.0.0.1-50`, `2001:db8::20` or `nas.local`. Defaults to this
    /// machine's network. Scanning a local network finds its IPv6 devices too.
    pub targets: Vec<String>,
    /// A preset (none, quick, common, web, remote, media, well-known) or ports like 22,80,8000-8100.
    #[arg(short, long, default_value = "common")]
    pub ports: String,
    /// Also list addresses that did not answer.
    #[arg(short, long)]
    pub all: bool,
    #[arg(short, long, value_enum, default_value_t = Format::Text)]
    pub format: Format,
    /// Write to this file instead of standard output.
    #[arg(short, long)]
    pub output: Option<PathBuf>,
    /// How long to wait for each ping, in milliseconds.
    #[arg(long, default_value_t = 1000)]
    pub timeout: u32,
    /// How many hosts to probe at once.
    #[arg(long, default_value_t = 128)]
    pub concurrency: usize,
    /// How to find hosts.
    #[arg(long, value_enum, default_value_t = Method::Both)]
    pub method: Method,
    /// Skip mDNS, SSDP and NetBIOS.
    #[arg(long)]
    pub no_discovery: bool,
    /// Skip reading banners, web titles and certificates.
    #[arg(long)]
    pub no_services: bool,
    /// Skip reverse DNS lookups.
    #[arg(long)]
    pub no_names: bool,
    /// Print no progress.
    #[arg(short, long)]
    pub quiet: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    Text,
    Json,
    Csv,
    /// One ip:port line per open port.
    IpPort,
}

impl From<Format> for hotaru_scan::export::Format {
    fn from(format: Format) -> Self {
        match format {
            Format::Text => Self::Text,
            Format::Json => Self::Json,
            Format::Csv => Self::Csv,
            Format::IpPort => Self::IpPort,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Method {
    Both,
    Icmp,
    Tcp,
}

impl From<Method> for hotaru_scan::probe::Method {
    fn from(method: Method) -> Self {
        match method {
            Method::Both => Self::Both,
            Method::Icmp => Self::Icmp,
            Method::Tcp => Self::Tcp,
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;

    use super::*;

    #[test]
    fn the_command_line_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn scans_take_targets_and_options() {
        let cli = Cli::parse_from([
            "hotaru",
            "scan",
            "10.0.0.0/24",
            "nas.local",
            "-p",
            "web",
            "-f",
            "json",
            "--all",
        ]);
        let Some(Command::Scan(args)) = cli.command else {
            panic!("expected a scan");
        };
        assert_eq!(args.targets, ["10.0.0.0/24", "nas.local"]);
        assert_eq!(args.ports, "web");
        assert_eq!(args.format, Format::Json);
        assert!(args.all);
        assert!(Cli::parse_from(["hotaru"]).command.is_none());
    }
}
