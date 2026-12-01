//! Names to addresses and back, through the system resolver, so `/etc/hosts`, systemd-resolved
//! and nss-mdns all have their say.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

/// Lookups run on blocking threads; this many at most, so a large scan cannot fill the pool.
static LOOKUPS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(32);

/// The name `ip` goes by, or `None` when nobody knows it.
pub async fn reverse(ip: Ipv4Addr, timeout: Duration) -> Option<String> {
    let _permit = LOOKUPS.acquire().await.ok()?;
    let lookup = tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&IpAddr::V4(ip)));
    let name = tokio::time::timeout(timeout, lookup)
        .await
        .ok()?
        .ok()?
        .ok()?;
    clean(&name, ip)
}

/// The IPv4 addresses of `name`.
pub async fn forward(name: String) -> Vec<Ipv4Addr> {
    tokio::task::spawn_blocking(move || dns_lookup::lookup_host(&name))
        .await
        .ok()
        .and_then(Result::ok)
        .map(|addresses| {
            addresses
                .filter_map(|address| match address {
                    IpAddr::V4(address) => Some(address),
                    IpAddr::V6(_) => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

/// `getnameinfo` echoes the address back when it has no name.
fn clean(name: &str, ip: Ipv4Addr) -> Option<String> {
    let name = name.trim().trim_end_matches('.');
    (!name.is_empty() && name.parse::<Ipv4Addr>() != Ok(ip)).then(|| name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echoed_addresses_are_no_names() {
        let ip = Ipv4Addr::new(10, 0, 0, 1);
        assert_eq!(clean("10.0.0.1", ip), None);
        assert_eq!(clean("", ip), None);
        assert_eq!(clean("router.lan.", ip).as_deref(), Some("router.lan"));
    }

    #[tokio::test]
    async fn localhost_resolves_both_ways() {
        assert!(
            forward("localhost".to_owned())
                .await
                .contains(&Ipv4Addr::LOCALHOST)
        );
        assert!(
            reverse(Ipv4Addr::LOCALHOST, Duration::from_secs(5))
                .await
                .is_some()
        );
    }
}
