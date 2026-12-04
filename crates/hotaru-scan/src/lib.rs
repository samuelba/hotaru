//! Hotaru's scan engine: which hosts answer on a network, and what they are.

pub mod device;
pub mod discover;
mod dns_servers;
pub mod engine;
pub mod export;
pub mod history;
pub mod host;
pub mod icmp;
pub mod interfaces;
pub mod neighbours;
mod netlink;
pub mod oui;
pub mod ports;
pub mod probe;
pub mod resolve;
pub mod scope;
pub mod services;
pub mod tailscale;
pub mod targets;
pub mod wol;

pub use engine::{Options, REMOTE_NOTE, ScanEvent, ScanSpec, Warning, scan};
pub use host::{Host, HostPatch, Mac};
pub use ports::{PortSet, Preset};
pub use targets::{Target, Targets};
