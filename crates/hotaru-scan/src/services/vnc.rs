//! The ways a VNC server lets clients in, read from its handshake. The connection ends before
//! any of them is chosen.

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::host::Vnc;

/// Answers the server's `greeting`, such as `RFB 003.008`, and reads the security types it
/// offers.
pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    greeting: &str,
) -> Option<Vnc> {
    let (major, minor) = version(greeting)?;
    let legacy = (major, minor) < (3, 7);
    let reply: &[u8] = if legacy {
        b"RFB 003.003\n"
    } else {
        b"RFB 003.008\n"
    };
    stream.write_all(reply).await.ok()?;
    let security = if legacy {
        let mut kind = [0; 4];
        stream.read_exact(&mut kind).await.ok()?;
        vec![u8::try_from(u32::from_be_bytes(kind)).unwrap_or(0)]
    } else {
        let count = stream.read_u8().await.ok()?;
        let mut kinds = vec![0; usize::from(count)];
        stream.read_exact(&mut kinds).await.ok()?;
        kinds
    };
    Some(Vnc {
        version: format!("{major}.{minor}"),
        // Zero means the server turned the connection down, such as after too many attempts.
        security: security.into_iter().filter(|&kind| kind != 0).collect(),
    })
}

/// The protocol version in a greeting such as `RFB 003.889`.
pub fn version(greeting: &str) -> Option<(u16, u16)> {
    let (major, minor) = greeting.strip_prefix("RFB ")?.trim().split_once('.')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn talk(server_sends: &'static [u8], greeting: &str) -> (Option<Vnc>, Vec<u8>) {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let serve = tokio::spawn(async move {
            let mut reply = [0; 12];
            server.read_exact(&mut reply).await.unwrap();
            server.write_all(server_sends).await.unwrap();
            reply.to_vec()
        });
        let vnc = handshake(&mut client, greeting).await;
        (vnc, serve.await.unwrap())
    }

    #[test]
    fn versions_are_read() {
        assert_eq!(version("RFB 003.008"), Some((3, 8)));
        assert_eq!(version("RFB 003.889"), Some((3, 889)));
        assert_eq!(version("RFB x"), None);
        assert_eq!(version("SSH-2.0"), None);
    }

    #[tokio::test]
    async fn security_types_are_listed() {
        let (vnc, reply) = talk(b"\x03\x1e\x23\x02", "RFB 003.889").await;
        assert_eq!(reply, b"RFB 003.008\n");
        let vnc = vnc.unwrap();
        assert_eq!(vnc.version, "3.889");
        assert_eq!(vnc.security, [30, 35, 2]);
        assert!(!vnc.open());
        assert_eq!(vnc.security_names(), ["Apple", "VNC password"]);
    }

    #[tokio::test]
    async fn old_servers_name_one_type() {
        let (vnc, reply) = talk(b"\0\0\0\x01", "RFB 003.003").await;
        assert_eq!(reply, b"RFB 003.003\n");
        assert!(vnc.unwrap().open());
    }

    #[tokio::test]
    async fn refusals_offer_nothing() {
        let (vnc, _) = talk(b"\x00\0\0\0\x05busy!", "RFB 003.008").await;
        assert_eq!(vnc.unwrap().security, Vec::<u8>::new());
    }
}
