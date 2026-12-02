//! One window at a time: the running Hotaru owns `dev.samuelba.Hotaru` on the session bus, and a
//! second launch hands over to it instead of opening another window.

use futures::channel::mpsc::{UnboundedSender, unbounded};
use futures::{SinkExt as _, Stream, StreamExt as _};
use zbus::{connection, fdo, interface, proxy};

use crate::desktop::portal;

pub const BUS_NAME: &str = "dev.samuelba.Hotaru";
pub const OBJECT_PATH: &str = "/dev/samuelba/Hotaru";

/// What another Hotaru asks the running one to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Bring the window to the front, with the activation token of the launch if it had one.
    Present(Option<String>),
    /// Scan these targets.
    Scan(String),
}

#[derive(Debug)]
struct Service {
    requests: UnboundedSender<Request>,
}

impl Service {
    fn send(&self, request: Request) -> fdo::Result<()> {
        self.requests
            .unbounded_send(request)
            .map_err(|_| fdo::Error::Failed("Hotaru is closing".into()))
    }
}

#[interface(name = "dev.samuelba.Hotaru")]
impl Service {
    /// Brings the window to the front. `token` is an XDG activation token, or empty.
    fn present(&self, token: &str) -> fdo::Result<()> {
        let token = (!token.is_empty()).then(|| token.to_owned());
        self.send(Request::Present(token))
    }

    /// Scans `targets`, such as `192.168.1.0/24`.
    fn scan(&self, targets: &str) -> fdo::Result<()> {
        if targets.trim().is_empty() || targets.len() > 4096 {
            return Err(fdo::Error::InvalidArgs("no targets".into()));
        }
        self.send(Request::Scan(targets.to_owned()))
    }
}

#[proxy(
    interface = "dev.samuelba.Hotaru",
    default_service = "dev.samuelba.Hotaru",
    default_path = "/dev/samuelba/Hotaru"
)]
trait Hotaru {
    fn present(&self, token: &str) -> zbus::Result<()>;
    fn scan(&self, targets: &str) -> zbus::Result<()>;
}

/// Hands `targets` (or nothing, to just raise the window with the activation `token`) to a
/// running Hotaru. True when one took it.
pub async fn hand_over(targets: Option<&str>, token: Option<&str>) -> bool {
    let attempt = async {
        let connection = portal::session().await?;
        if !portal::has_owner(&connection, BUS_NAME).await? {
            return Ok::<_, zbus::Error>(false);
        }
        let running = HotaruProxy::new(&connection).await?;
        match targets {
            Some(targets) => running.scan(targets).await?,
            None => running.present(token.unwrap_or_default()).await?,
        }
        Ok(true)
    };
    attempt
        .await
        .inspect_err(|error| tracing::debug!(%error, "no Hotaru to hand over to"))
        .unwrap_or(false)
}

/// Owns the bus name for as long as the stream is polled and yields what other launches ask.
pub fn requests() -> impl Stream<Item = Request> {
    iced::stream::channel(16, async |mut output| {
        let (sender, mut receiver) = unbounded();
        let served = connection::Builder::session()
            .name(BUS_NAME)
            .serve_at(OBJECT_PATH, Service { requests: sender })
            .build()
            .await;
        let _connection = match served {
            Ok(connection) => connection,
            Err(error) => {
                tracing::info!(%error, "cannot own {BUS_NAME}");
                futures::future::pending::<()>().await;
                return;
            }
        };
        while let Some(request) = receiver.next().await {
            if output.send(request).await.is_err() {
                break;
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_pass_through_and_empty_scans_are_refused() {
        let (sender, mut receiver) = unbounded();
        let service = Service { requests: sender };
        assert!(service.present("").is_ok());
        assert!(service.present("launch-token").is_ok());
        assert!(service.scan(" ").is_err());
        assert!(service.scan("10.0.0.0/24").is_ok());
        assert_eq!(receiver.try_recv().ok(), Some(Request::Present(None)));
        assert_eq!(
            receiver.try_recv().ok(),
            Some(Request::Present(Some("launch-token".to_owned())))
        );
        assert_eq!(
            receiver.try_recv().ok(),
            Some(Request::Scan("10.0.0.0/24".to_owned()))
        );
    }
}
