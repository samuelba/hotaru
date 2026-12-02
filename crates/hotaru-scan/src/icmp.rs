//! ICMP echo over one socket per address family, opened once for the whole process.
//!
//! Each socket is the unprivileged kind Linux offers to the groups in
//! `net.ipv4.ping_group_range`. Where that is refused, a binary given `CAP_NET_RAW` pings through
//! a helper process that holds raw sockets instead (see [`use_helper`] and [`serve`]); any other
//! process opens raw sockets itself, which works only with the capability. One thread per socket
//! reads the replies and hands each to the ping waiting for it, so a ping may come from any
//! runtime.

mod helper;

pub use helper::serve;

use std::collections::HashMap;
use std::ffi::OsString;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{LazyLock, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::oneshot;

const ECHO_REQUEST_V4: u8 = 8;
const ECHO_REPLY_V4: u8 = 0;
const ECHO_REQUEST_V6: u8 = 128;
const ECHO_REPLY_V6: u8 = 129;
const PAYLOAD: usize = 16;
/// How long a full send buffer may hold a ping back before it tries again.
const SEND_RETRY: Duration = Duration::from_millis(2);
/// The longest pause between reads after reading keeps failing.
const MAX_READ_PAUSE: Duration = Duration::from_secs(1);

static HELPER_COMMAND: OnceLock<(PathBuf, OsString)> = OnceLock::new();
static HELPER: LazyLock<Option<helper::Client>> = LazyLock::new(|| {
    let (program, argument) = HELPER_COMMAND.get()?;
    let mut command = std::process::Command::new(program);
    command.arg(argument);
    helper::Client::spawn(command)
});
static V4: LazyLock<Option<Way>> = LazyLock::new(|| Way::open(Family::V4));
static V6: LazyLock<Option<Way>> = LazyLock::new(|| Way::open(Family::V6));

/// Pings that the unprivileged socket refuses go through `program` run with `argument`, which
/// must call [`serve`]. Takes effect only before the first ping.
pub fn use_helper(program: impl Into<PathBuf>, argument: impl Into<OsString>) {
    let _ = HELPER_COMMAND.set((program.into(), argument.into()));
}

/// Opens both sockets, or starts the helper, now rather than at the first ping.
pub fn open() {
    LazyLock::force(&V4);
    LazyLock::force(&V6);
}

/// How to ping `ip`; `None` when this process may not send pings.
pub(crate) fn endpoint(ip: IpAddr) -> Option<&'static Way> {
    match ip {
        IpAddr::V4(_) => V4.as_ref(),
        IpAddr::V6(_) => V6.as_ref(),
    }
}

/// This process's own socket for `ip`, as the helper uses it.
fn local(ip: IpAddr) -> Option<&'static Endpoint> {
    match endpoint(ip)? {
        Way::Socket(endpoint) => Some(endpoint),
        Way::Helper => None,
    }
}

#[derive(Debug)]
pub(crate) enum Way {
    Socket(Endpoint),
    Helper,
}

impl Way {
    fn open(family: Family) -> Option<Self> {
        if let Some(endpoint) = Endpoint::open(family, Type::DGRAM) {
            return Some(Self::Socket(endpoint));
        }
        let way = if HELPER_COMMAND.get().is_some() {
            HELPER
                .as_ref()
                .filter(|helper| helper.can(family))
                .map(|_| Self::Helper)
        } else {
            Endpoint::open(family, Type::RAW).map(Self::Socket)
        };
        if way.is_none() {
            tracing::info!(?family, "ICMP is not available");
        }
        way
    }

    /// Sends one echo request to `ip` and waits up to `timeout` for its reply.
    pub(crate) async fn echo(&'static self, ip: IpAddr, timeout: Duration) -> Option<Echo> {
        let target = crate::scope::socket(ip, 0);
        match self {
            Self::Socket(endpoint) => endpoint.echo(target, timeout).await,
            Self::Helper => HELPER.as_ref()?.echo(target, timeout).await,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Family {
    V4,
    V6,
}

/// An answered ping.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Echo {
    pub rtt: Duration,
    /// Only a raw IPv4 socket sees the reply's IP header.
    pub ttl: Option<u8>,
}

/// What a received packet says, when it is an echo reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Reply {
    identifier: u16,
    sequence: u16,
    ttl: Option<u8>,
}

type Waiting = HashMap<(IpAddr, u16), oneshot::Sender<Option<u8>>>;

#[derive(Debug)]
pub(crate) struct Endpoint {
    socket: UdpSocket,
    family: Family,
    raw: bool,
    /// A raw socket sees every echo reply to this machine; ours carry this identifier. On an
    /// unprivileged socket the kernel sets the identifier and passes on only our replies.
    identifier: u16,
    sequence: AtomicU16,
    waiting: Mutex<Waiting>,
    /// Whether the thread that reads replies runs.
    listening: OnceLock<bool>,
}

impl Endpoint {
    /// A `kind` socket: `DGRAM` for the unprivileged one, `RAW` for the one that needs
    /// `CAP_NET_RAW`.
    fn open(family: Family, kind: Type) -> Option<Self> {
        let (domain, protocol) = match family {
            Family::V4 => (Domain::IPV4, Protocol::ICMPV4),
            Family::V6 => (Domain::IPV6, Protocol::ICMPV6),
        };
        let raw = kind == Type::RAW;
        let socket = Socket::new(domain, kind, Some(protocol))
            .and_then(|socket| socket.set_nonblocking(true).map(|()| socket))
            .inspect_err(|error| tracing::debug!(%error, ?family, raw, "no ICMP socket"))
            .ok()?;
        tracing::debug!(?family, raw, "opened an ICMP socket");
        Some(Self {
            socket: socket.into(),
            family,
            raw,
            identifier: unpredictable(),
            sequence: AtomicU16::new(unpredictable()),
            waiting: Mutex::default(),
            listening: OnceLock::new(),
        })
    }

    /// Sends one echo request to `target` and waits up to `timeout` for its reply.
    async fn echo(&'static self, target: SocketAddr, timeout: Duration) -> Option<Echo> {
        if !self.listen() {
            return None;
        }
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed);
        let (answered, answer) = oneshot::channel();
        let key = (target.ip(), sequence);
        self.waiting().insert(key, answered);
        let _forget = Forget {
            endpoint: self,
            key,
        };
        let request = request(self.family, self.identifier, sequence);
        let start = Instant::now();
        tokio::time::timeout(timeout, self.send(&request, target))
            .await
            .ok()?
            .ok()?;
        let ttl = tokio::time::timeout(timeout.saturating_sub(start.elapsed()), answer)
            .await
            .ok()?
            .ok()?;
        Some(Echo {
            rtt: start.elapsed(),
            ttl,
        })
    }

    async fn send(&self, packet: &[u8], target: SocketAddr) -> io::Result<()> {
        loop {
            match self.socket.send_to(packet, target) {
                Ok(_) => return Ok(()),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    tokio::time::sleep(SEND_RETRY).await;
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn waiting(&self) -> std::sync::MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts the thread that reads replies, on the first ping: after [`open`], so it never
    /// holds a capability the process dropped. False when it cannot run.
    fn listen(&'static self) -> bool {
        *self.listening.get_or_init(|| match self.start_listening() {
            Ok(()) => true,
            Err(error) => {
                tracing::warn!(%error, "cannot read ICMP replies");
                false
            }
        })
    }

    fn start_listening(&'static self) -> io::Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let socket = {
            let _inside = runtime.enter();
            tokio::net::UdpSocket::from_std(self.socket.try_clone()?)?
        };
        std::thread::Builder::new()
            .name("hotaru-icmp".to_owned())
            .spawn(move || runtime.block_on(self.receive(socket)))?;
        Ok(())
    }

    async fn receive(&self, socket: tokio::net::UdpSocket) {
        let mut buffer = [0; 2048];
        let mut pause = SEND_RETRY;
        loop {
            match socket.recv_from(&mut buffer).await {
                Ok((length, from)) => {
                    pause = SEND_RETRY;
                    self.dispatch(from.ip(), &buffer[..length]);
                }
                Err(error) => {
                    tracing::debug!(%error, "reading an ICMP reply failed");
                    tokio::time::sleep(pause).await;
                    pause = (pause * 2).min(MAX_READ_PAUSE);
                }
            }
        }
    }

    fn dispatch(&self, from: IpAddr, packet: &[u8]) {
        let Some(reply) = parse(self.family, self.raw, packet) else {
            return;
        };
        if self.raw && reply.identifier != self.identifier {
            return;
        }
        if let Some(answered) = self.waiting().remove(&(from, reply.sequence)) {
            let _ = answered.send(reply.ttl);
        }
    }
}

/// Stops waiting for a reply that did not come in time.
struct Forget {
    endpoint: &'static Endpoint,
    key: (IpAddr, u16),
}

impl Drop for Forget {
    fn drop(&mut self) {
        self.endpoint.waiting().remove(&self.key);
    }
}

/// A number another host cannot guess from the process id or the clock, so a forged reply
/// cannot claim a ping that was never answered.
fn unpredictable() -> u16 {
    let [.., high, low] = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish()
        .to_be_bytes();
    u16::from_be_bytes([high, low])
}

/// An echo request. The kernel fills in the `ICMPv6` checksum, and on an unprivileged socket
/// the identifier and the IPv4 checksum too.
fn request(family: Family, identifier: u16, sequence: u16) -> [u8; 8 + PAYLOAD] {
    let mut packet = [0; 8 + PAYLOAD];
    packet[0] = match family {
        Family::V4 => ECHO_REQUEST_V4,
        Family::V6 => ECHO_REQUEST_V6,
    };
    packet[4..6].copy_from_slice(&identifier.to_be_bytes());
    packet[6..8].copy_from_slice(&sequence.to_be_bytes());
    if family == Family::V4 {
        let sum = checksum(&packet);
        packet[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    packet
}

/// The internet checksum of RFC 1071.
fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap_or(u16::MAX)
}

/// Reads an echo reply. A raw IPv4 socket hands over the IP header too; the others start at
/// the ICMP message.
fn parse(family: Family, raw: bool, packet: &[u8]) -> Option<Reply> {
    let (message, ttl) = if family == Family::V4 && raw {
        let header = usize::from(packet.first()? & 0x0f) * 4;
        (packet.get(header..)?, Some(*packet.get(8)?))
    } else {
        (packet, None)
    };
    let reply = match family {
        Family::V4 => ECHO_REPLY_V4,
        Family::V6 => ECHO_REPLY_V6,
    };
    if message.len() < 8 || message[0] != reply || message[1] != 0 {
        return None;
    }
    Some(Reply {
        identifier: u16::from_be_bytes([message[4], message[5]]),
        sequence: u16::from_be_bytes([message[6], message[7]]),
        ttl,
    })
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    fn target(ip: IpAddr) -> SocketAddr {
        crate::scope::socket(ip, 0)
    }

    fn waits_for(endpoint: &Endpoint, ip: IpAddr) -> bool {
        endpoint.waiting().keys().any(|(address, _)| *address == ip)
    }

    #[test]
    fn requests_carry_their_identifier_sequence_and_a_valid_checksum() {
        let packet = request(Family::V4, 0x1234, 7);
        assert_eq!(&packet[..2], &[ECHO_REQUEST_V4, 0]);
        assert_eq!(&packet[4..8], &[0x12, 0x34, 0, 7]);
        assert_eq!(checksum(&packet), 0);
        let packet = request(Family::V6, 0x1234, 7);
        assert_eq!(&packet[..4], &[ECHO_REQUEST_V6, 0, 0, 0]);
    }

    #[test]
    fn the_checksum_follows_rfc_1071() {
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(checksum(&data), !0xddf2);
        assert_eq!(checksum(&[0xff]), !0xff00);
    }

    #[test]
    fn a_raw_ipv4_reply_gives_its_ttl() {
        let mut packet = vec![
            0x45, 0, 0, 28, 0, 0, 0, 0, 57, 1, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ];
        packet.extend_from_slice(&[ECHO_REPLY_V4, 0, 0, 0, 0x12, 0x34, 0, 9]);
        assert_eq!(
            parse(Family::V4, true, &packet),
            Some(Reply {
                identifier: 0x1234,
                sequence: 9,
                ttl: Some(57)
            })
        );
        assert_eq!(parse(Family::V4, false, &packet), None);
    }

    #[test]
    fn only_echo_replies_count() {
        let reply = [ECHO_REPLY_V4, 0, 0, 0, 0, 1, 0, 2];
        assert_eq!(
            parse(Family::V4, false, &reply),
            Some(Reply {
                identifier: 1,
                sequence: 2,
                ttl: None
            })
        );
        let mut request = reply;
        request[0] = ECHO_REQUEST_V4;
        assert_eq!(parse(Family::V4, false, &request), None);
        let unreachable = [3, 3, 0, 0, 0, 1, 0, 2];
        assert_eq!(parse(Family::V4, false, &unreachable), None);
        assert_eq!(parse(Family::V4, false, &reply[..7]), None);
        let v6 = [ECHO_REPLY_V6, 0, 0, 0, 0, 1, 0, 2];
        assert!(parse(Family::V6, true, &v6).is_some());
        assert_eq!(parse(Family::V6, false, &reply), None);
    }

    /// Other tests ping `127.0.0.1` and `::1` through the same sockets at the same time, so only
    /// the address no other test uses can show that nothing is left waiting.
    #[tokio::test]
    async fn localhost_answers_concurrent_pings() {
        for (ip, alone) in [
            (IpAddr::V4(Ipv4Addr::new(127, 0, 0, 77)), true),
            (IpAddr::V6(Ipv6Addr::LOCALHOST), false),
        ] {
            let Some(endpoint) = local(ip) else {
                continue;
            };
            let pings = (0..20).map(|_| endpoint.echo(target(ip), Duration::from_secs(2)));
            let answered = futures::future::join_all(pings).await;
            assert!(answered.iter().all(Option::is_some), "{ip} missed a reply");
            assert!(!alone || !waits_for(endpoint, ip));
        }
    }

    #[tokio::test]
    async fn a_silent_address_times_out_and_is_forgotten() {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let Some(endpoint) = local(ip) else {
            return;
        };
        let timeout = Duration::from_millis(100);
        assert!(endpoint.echo(target(ip), timeout).await.is_none());
        assert!(!waits_for(endpoint, ip));
    }
}
