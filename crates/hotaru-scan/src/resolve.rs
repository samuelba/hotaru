//! Names to addresses and back, through the system resolver, so `/etc/hosts`, systemd-resolved
//! and nss-mdns all have their say.

use std::net::IpAddr;
use std::time::Duration;

/// Lookups run on blocking threads; this many at most, so a large scan cannot fill the pool.
static LOOKUPS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(32);

/// The name `ip` goes by, or `None` when nobody knows it.
pub async fn reverse(ip: IpAddr, timeout: Duration) -> Option<String> {
    let _permit = LOOKUPS.acquire().await.ok()?;
    let lookup = tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&ip));
    let name = tokio::time::timeout(timeout, lookup)
        .await
        .ok()?
        .ok()?
        .ok()?;
    clean(&name, ip)
}

/// The addresses of `name`, IPv4 and IPv6, each once.
pub async fn forward(name: String) -> Vec<IpAddr> {
    let mut addresses: Vec<IpAddr> =
        tokio::task::spawn_blocking(move || dns_lookup::lookup_host(&name))
            .await
            .ok()
            .and_then(Result::ok)
            .map(Iterator::collect)
            .unwrap_or_default();
    let mut seen = std::collections::HashSet::new();
    addresses.retain(|address| seen.insert(*address));
    addresses
}

/// `getnameinfo` echoes the address back when it has no name.
fn clean(name: &str, ip: IpAddr) -> Option<String> {
    let name = name.trim().trim_end_matches('.');
    let echoed = name
        .split('%')
        .next()
        .and_then(|name| name.parse::<IpAddr>().ok());
    (!name.is_empty() && echoed != Some(ip)).then(|| name.to_owned())
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn echoed_addresses_are_no_names() {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(clean("10.0.0.1", ip), None);
        let ip = IpAddr::V6("fe80::1".parse().unwrap());
        assert_eq!(clean("fe80::1%eth0", ip), None);
        assert_eq!(clean("", ip), None);
        assert_eq!(clean("router.lan.", ip).as_deref(), Some("router.lan"));
    }

    #[tokio::test]
    async fn localhost_resolves_both_ways() {
        assert!(
            forward("localhost".to_owned())
                .await
                .contains(&IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        assert!(
            reverse(Ipv4Addr::LOCALHOST.into(), Duration::from_secs(5))
                .await
                .is_some()
        );
    }
}
