//! The deb and rpm give the binary `CAP_NET_RAW`, which Hotaru needs only for raw ICMP sockets,
//! where `net.ipv4.ping_group_range` leaves the unprivileged ones closed. The main process gives
//! every capability up at once and pings through a helper process: a copy of this binary, started
//! with [`HELPER`], that opens the raw sockets, gives the capabilities up too and answers pings
//! over a pipe (see `hotaru_scan::icmp`).
//!
//! A process started from a binary with a file capability is non-dumpable, so other processes
//! of the user cannot look into it, and the desktop portals then refuse it. The main process holds
//! no raw socket, so it turns dumpable again; the helper stays non-dumpable, so no other process
//! can take its sockets.

use std::ffi::OsStr;

use caps::{CapSet, Capability};
use rustix::process::{DumpableBehavior, set_dumpable_behavior};

/// The hidden argument that makes this binary the ping helper.
pub const HELPER: &str = "__ping-helper";

/// Whether this process was started as the ping helper.
pub fn is_helper() -> bool {
    std::env::args_os().nth(1).as_deref() == Some(OsStr::new(HELPER))
}

/// For the main process. Must run before any other thread starts: each thread has its own
/// capabilities, and a new thread starts with its creator's.
pub fn drop_for_main() -> anyhow::Result<()> {
    let could_ping =
        caps::has_cap(None, CapSet::Permitted, Capability::CAP_NET_RAW).unwrap_or(false);
    drop_all()?;
    set_dumpable_behavior(DumpableBehavior::Dumpable)?;
    if could_ping {
        hotaru_scan::icmp::use_helper("/proc/self/exe", HELPER);
    }
    Ok(())
}

/// For the ping helper: opens its sockets, gives the capabilities up and answers pings until the
/// main process ends.
pub fn serve_pings() -> anyhow::Result<()> {
    hotaru_scan::icmp::open();
    drop_all()?;
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    let _ = rustix::thread::set_name(c"hotaru-ping");
    hotaru_scan::icmp::serve()?;
    Ok(())
}

fn drop_all() -> anyhow::Result<()> {
    for set in [
        CapSet::Ambient,
        CapSet::Inheritable,
        CapSet::Effective,
        CapSet::Permitted,
    ] {
        // A sandbox may refuse the call even when there is nothing to drop.
        if let Err(error) = caps::clear(None, set) {
            tracing::debug!(%error, ?set, "cannot clear the capabilities");
        }
    }
    let held = caps::read(None, CapSet::Permitted)
        .map_err(|error| anyhow::anyhow!("cannot read the capabilities: {error}"))?;
    anyhow::ensure!(
        held.is_empty(),
        "cannot give up the capabilities {held:?}; refusing to run with them"
    );
    Ok(())
}
