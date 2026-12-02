//! A helper process that holds the raw ICMP sockets for a binary given `CAP_NET_RAW`.
//!
//! Starting a binary with a file capability makes the process non-dumpable, and the desktop
//! portals then cannot tell which app calls them. The main process turns dumpable again once it
//! gave the capability up, which is safe only while it holds no raw socket: another process of the
//! user could take one and send any packet. So the helper holds them: it opens its sockets, gives
//! the capability up, stays non-dumpable and answers pings, one line each, over its standard
//! input and output:
//!
//! ```text
//! ready <v4> <v6>                          once, from the helper: 1 for each family it can ping
//! <id> <address> <scope> <timeout ms>      a ping, from the main process
//! <id> <round trip in µs or -> <ttl or ->  its answer
//! ```
//!
//! The helper ends when its input does, so when the main process does.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
use tokio::sync::{Semaphore, mpsc, oneshot};

use super::{Echo, Family};

/// How long the helper may take to open its sockets and say so.
const READY_TIMEOUT: Duration = Duration::from_secs(5);
/// How much longer than the ping's own timeout the main process waits for the helper's answer.
const ANSWER_MARGIN: Duration = Duration::from_secs(1);
/// The longest timeout the helper accepts for one ping.
const MAX_TIMEOUT: Duration = Duration::from_secs(10);
/// How many pings the helper waits for at once; it refuses more.
const MAX_IN_FLIGHT: usize = 4096;

type Waiting = HashMap<u32, oneshot::Sender<Option<Echo>>>;

/// The main process's side: starts the helper and passes pings to it.
#[derive(Debug)]
pub(super) struct Client {
    input: Mutex<ChildStdin>,
    next: AtomicU32,
    waiting: Arc<Mutex<Waiting>>,
    alive: Arc<AtomicBool>,
    v4: bool,
    v6: bool,
    _child: Child,
}

impl Client {
    /// Runs `command` and waits until it says which families it can ping.
    pub(super) fn spawn(mut command: Command) -> Option<Self> {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .inspect_err(|error| tracing::warn!(%error, "cannot start the ping helper"))
            .ok()?;
        let (Some(input), Some(output)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            return None;
        };
        let waiting = Arc::new(Mutex::default());
        let alive = Arc::new(AtomicBool::new(true));
        let (ready, said) = std::sync::mpsc::channel();
        let reader = {
            let waiting = Arc::clone(&waiting);
            let alive = Arc::clone(&alive);
            std::thread::Builder::new()
                .name("hotaru-ping-answers".to_owned())
                .spawn(move || read_answers(output, &ready, &waiting, &alive))
        };
        let families = reader
            .ok()
            .and_then(|_| said.recv_timeout(READY_TIMEOUT).ok());
        let Some((v4, v6)) = families else {
            tracing::warn!("the ping helper did not start");
            let _ = child.kill();
            return None;
        };
        tracing::debug!(v4, v6, "started the ping helper");
        Some(Self {
            input: Mutex::new(input),
            next: AtomicU32::new(0),
            waiting,
            alive,
            v4,
            v6,
            _child: child,
        })
    }

    pub(super) fn can(&self, family: Family) -> bool {
        match family {
            Family::V4 => self.v4,
            Family::V6 => self.v6,
        }
    }

    pub(super) async fn echo(&self, target: SocketAddr, timeout: Duration) -> Option<Echo> {
        if !self.alive.load(Ordering::Relaxed) {
            return None;
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (answered, answer) = oneshot::channel();
        lock(&self.waiting).insert(id, answered);
        let _forget = Forget {
            waiting: &self.waiting,
            id,
        };
        lock(&self.input)
            .write_all(request(id, target, timeout).as_bytes())
            .ok()?;
        tokio::time::timeout(timeout + ANSWER_MARGIN, answer)
            .await
            .ok()?
            .ok()?
    }
}

/// Hands each answer to the ping waiting for it, until the helper ends.
fn read_answers(
    output: impl std::io::Read,
    ready: &std::sync::mpsc::Sender<(bool, bool)>,
    waiting: &Mutex<Waiting>,
    alive: &AtomicBool,
) {
    let mut lines = BufReader::new(output).lines();
    if let Some(families) = lines
        .next()
        .and_then(Result::ok)
        .and_then(|line| parse_ready(&line))
    {
        let _ = ready.send(families);
        for line in lines.map_while(Result::ok) {
            if let Some((id, echo)) = parse_answer(&line)
                && let Some(answered) = lock(waiting).remove(&id)
            {
                let _ = answered.send(echo);
            }
        }
    }
    alive.store(false, Ordering::Relaxed);
    lock(waiting).clear();
    tracing::warn!("the ping helper ended");
}

struct Forget<'a> {
    waiting: &'a Mutex<Waiting>,
    id: u32,
}

impl Drop for Forget<'_> {
    fn drop(&mut self) {
        lock(self.waiting).remove(&self.id);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The helper's side: answers pings from standard input on standard output with this process's
/// own sockets, until standard input ends. Open them with [`super::open`] and give up the
/// capability first.
pub fn serve() -> std::io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let (answers, mut written) = mpsc::unbounded_channel::<String>();
        let writer = tokio::spawn(async move {
            let mut stdout = tokio::io::stdout();
            while let Some(line) = written.recv().await {
                if stdout.write_all(line.as_bytes()).await.is_err() || stdout.flush().await.is_err()
                {
                    break;
                }
            }
        });
        let v4 = super::local(IpAddr::from([0, 0, 0, 0])).is_some();
        let v6 = super::local(IpAddr::from([0u16; 8])).is_some();
        let _ = answers.send(ready(v4, v6));
        let permits = Arc::new(Semaphore::new(MAX_IN_FLIGHT));
        let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
        while let Some(line) = lines.next_line().await? {
            let Some((id, target, timeout)) = parse_request(&line) else {
                continue;
            };
            let endpoint = super::local(target.ip());
            let (Some(endpoint), Ok(permit)) = (endpoint, Arc::clone(&permits).try_acquire_owned())
            else {
                let _ = answers.send(answer(id, None));
                continue;
            };
            let answers = answers.clone();
            tokio::spawn(async move {
                let echo = endpoint.echo(target, timeout).await;
                drop(permit);
                let _ = answers.send(answer(id, echo));
            });
        }
        drop(answers);
        let _ = writer.await;
        Ok(())
    })
}

fn ready(v4: bool, v6: bool) -> String {
    format!("ready {} {}\n", u8::from(v4), u8::from(v6))
}

fn parse_ready(line: &str) -> Option<(bool, bool)> {
    match line.split(' ').collect::<Vec<_>>()[..] {
        ["ready", v4, v6] => Some((v4 == "1", v6 == "1")),
        _ => None,
    }
}

fn request(id: u32, target: SocketAddr, timeout: Duration) -> String {
    let scope = match target {
        SocketAddr::V6(address) => address.scope_id(),
        SocketAddr::V4(_) => 0,
    };
    format!("{id} {} {scope} {}\n", target.ip(), timeout.as_millis())
}

/// A ping from the main process, refused when anything in it is out of place.
fn parse_request(line: &str) -> Option<(u32, SocketAddr, Duration)> {
    let [id, ip, scope, timeout] = line.split(' ').collect::<Vec<_>>()[..] else {
        return None;
    };
    let id = id.parse().ok()?;
    let scope: u32 = scope.parse().ok()?;
    let timeout = Duration::from_millis(timeout.parse().ok()?);
    if timeout > MAX_TIMEOUT {
        return None;
    }
    let target = match ip.parse().ok()? {
        IpAddr::V6(address) => SocketAddrV6::new(address, 0, 0, scope).into(),
        IpAddr::V4(address) if scope == 0 => SocketAddr::new(IpAddr::V4(address), 0),
        IpAddr::V4(_) => return None,
    };
    Some((id, target, timeout))
}

fn answer(id: u32, echo: Option<Echo>) -> String {
    match echo {
        Some(echo) => {
            let ttl = echo
                .ttl
                .map_or_else(|| "-".to_owned(), |ttl| ttl.to_string());
            format!("{id} {} {ttl}\n", echo.rtt.as_micros())
        }
        None => format!("{id} - -\n"),
    }
}

fn parse_answer(line: &str) -> Option<(u32, Option<Echo>)> {
    let [id, rtt, ttl] = line.split(' ').collect::<Vec<_>>()[..] else {
        return None;
    };
    let id = id.parse().ok()?;
    if rtt == "-" {
        return Some((id, None));
    }
    let echo = Echo {
        rtt: Duration::from_micros(rtt.parse().ok()?),
        ttl: if ttl == "-" {
            None
        } else {
            Some(ttl.parse().ok()?)
        },
    };
    Some((id, Some(echo)))
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn requests_and_answers_survive_the_pipe() {
        let link_local = SocketAddrV6::new(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1), 0, 0, 3);
        for target in [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 7)), 0),
            link_local.into(),
        ] {
            let line = request(9, target, Duration::from_millis(800));
            let parsed = parse_request(line.trim_end()).unwrap();
            assert_eq!(parsed, (9, target, Duration::from_millis(800)));
        }
        let echo = Echo {
            rtt: Duration::from_micros(1234),
            ttl: Some(64),
        };
        let (id, back) = parse_answer(answer(4, Some(echo)).trim_end()).unwrap();
        assert_eq!(id, 4);
        let back = back.unwrap();
        assert_eq!((back.rtt, back.ttl), (echo.rtt, echo.ttl));
        assert!(
            parse_answer(answer(5, None).trim_end())
                .unwrap()
                .1
                .is_none()
        );
        assert_eq!(
            parse_ready(ready(true, false).trim_end()),
            Some((true, false))
        );
    }

    #[test]
    fn the_helper_refuses_requests_out_of_place() {
        for line in [
            "",
            "1 192.168.1.7 0",
            "1 192.168.1.7 0 100 extra",
            "x 192.168.1.7 0 100",
            "1 not-an-address 0 100",
            "1 192.168.1.7 2 100",
            "1 192.168.1.7 0 60000",
            "1 192.168.1.7 0 -5",
        ] {
            assert_eq!(parse_request(line), None, "{line:?}");
        }
    }

    /// A stand-in helper that answers every ping at once with 1.5 ms and a TTL of 64.
    fn fake_helper() -> Command {
        let mut command = Command::new("sh");
        command.args([
            "-c",
            "echo ready 1 0; while read id ip scope timeout; do echo \"$id 1500 64\"; done",
        ]);
        command
    }

    #[tokio::test]
    async fn the_main_process_gets_the_helpers_answers() {
        let client = Client::spawn(fake_helper()).unwrap();
        assert!(client.can(Family::V4) && !client.can(Family::V6));
        let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)), 0);
        let pings = (0..10).map(|_| client.echo(target, Duration::from_secs(2)));
        for echo in futures::future::join_all(pings).await {
            let echo = echo.unwrap();
            assert_eq!(
                (echo.rtt, echo.ttl),
                (Duration::from_micros(1500), Some(64))
            );
        }
        assert!(lock(&client.waiting).is_empty());
    }

    #[tokio::test]
    async fn a_helper_that_ends_fails_its_pings_at_once() {
        let mut command = Command::new("sh");
        command.args(["-c", "echo ready 1 1"]);
        let client = Client::spawn(command).unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let started = std::time::Instant::now();
        assert!(client.echo(target, Duration::from_secs(5)).await.is_none());
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn a_helper_that_never_says_ready_is_not_used() {
        let mut command = Command::new("sh");
        command.args(["-c", "echo hello"]);
        assert!(Client::spawn(command).is_none());
    }
}
