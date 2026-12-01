//! The session bus and the desktop's own file dialog, through the `FileChooser` portal.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use futures::StreamExt as _;
use zbus::{OwnedVariant, Variant};

/// The usual D-Bus reply timeout: a service that has not answered by then is stuck.
const REPLY: Duration = Duration::from_secs(25);
const DESTINATION: &str = "org.freedesktop.portal.Desktop";
const PATH: &str = "/org/freedesktop/portal/desktop";

/// A new connection to the session bus, giving up after [`REPLY`].
pub async fn session() -> zbus::Result<zbus::Connection> {
    let connecting = zbus::connection::Builder::session()
        .method_timeout(REPLY)
        .build();
    tokio::time::timeout(REPLY, connecting).await.map_err(|_| {
        zbus::Error::InputOutput(std::io::Error::from(std::io::ErrorKind::TimedOut).into())
    })?
}

/// Whether some client owns `name` on the session bus.
pub async fn has_owner(connection: &zbus::Connection, name: &str) -> zbus::Result<bool> {
    zbus::fdo::DBusProxy::new(connection)
        .await?
        .name_has_owner(name.try_into()?)
        .await
        .map_err(zbus::Error::from)
}

static REQUESTS: AtomicU32 = AtomicU32::new(0);

fn token() -> String {
    let request = REQUESTS.fetch_add(1, Ordering::Relaxed);
    format!("hotaru_{}_{request}", std::process::id())
}

/// Asks where to save `name`; `None` when the dialog was canceled.
pub async fn save_file(title: &str, name: &str) -> Result<Option<PathBuf>, String> {
    let token = token();
    let options: HashMap<&str, Variant<'_>> = HashMap::from([
        ("handle_token", Variant::from(token.clone())),
        ("modal", Variant::from(true)),
        ("current_name", Variant::from(name)),
    ]);
    let answer = request("SaveFile", &token, &("", title, options))
        .await
        .map_err(|error| format!("the file dialog failed: {error}"))?;
    Ok(answer.and_then(|results| {
        let uris = Vec::<String>::try_from(results.get("uris")?.clone()).ok()?;
        file_path(uris.first()?)
    }))
}

/// Calls `method` on the file chooser and waits for its answer; `None` when canceled.
async fn request<B>(
    method: &str,
    token: &str,
    body: &B,
) -> zbus::Result<Option<HashMap<String, OwnedVariant>>>
where
    B: serde::Serialize + zbus::zvariant::DynamicType,
{
    let connection = session().await?;
    let sender = connection
        .unique_name()
        .map(|name| name.trim_start_matches(':').replace('.', "_"))
        .ok_or_else(|| zbus::Error::Failure("the bus gave no name".to_owned()))?;
    let request_path = format!("{PATH}/request/{sender}/{token}");
    let request = zbus::Proxy::new(
        &connection,
        DESTINATION,
        request_path.as_str(),
        "org.freedesktop.portal.Request",
    )
    .await?;
    let mut responses = request.receive_signal("Response").await?;
    zbus::Proxy::new(
        &connection,
        DESTINATION,
        PATH,
        "org.freedesktop.portal.FileChooser",
    )
    .await?
    .call_method(method, body)
    .await?;
    let message = responses
        .next()
        .await
        .ok_or_else(|| zbus::Error::Failure("the portal did not answer".to_owned()))?;
    let (response, results): (u32, HashMap<String, OwnedVariant>) = message.body().deserialize()?;
    Ok((response == 0).then_some(results))
}

/// The path of a `file://` URI, percent-decoded.
pub fn file_path(uri: &str) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt as _;

    let bytes = uri.strip_prefix("file://")?.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hex = std::str::from_utf8(bytes.get(index + 1..index + 3)?).ok()?;
            decoded.push(u8::from_str_radix(hex, 16).ok()?);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    Some(PathBuf::from(std::ffi::OsString::from_vec(decoded)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_uris_are_decoded() {
        assert_eq!(
            file_path("file:///home/me/scan%20results.csv"),
            Some(PathBuf::from("/home/me/scan results.csv"))
        );
        assert_eq!(file_path("https://example.com"), None);
        assert_eq!(file_path("file:///bad%zz"), None);
        assert_ne!(token(), token());
    }
}
