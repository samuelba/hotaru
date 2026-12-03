//! What a remote desktop server asks of clients, and the certificate it presents, which is
//! usually made out to the computer's name.

use std::net::IpAddr;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;

use super::tls;
use crate::host::{Rdp, RdpSecurity};

const PROTOCOL_TLS: u32 = 1;
const PROTOCOL_CREDSSP: u32 = 2;
const NEGOTIATION_RESPONSE: u8 = 2;
const NEGOTIATION_FAILURE: u8 = 3;
const TLS_NOT_ALLOWED: u32 = 2;
const TLS_CERTIFICATE_MISSING: u32 = 3;
const CREDSSP_REQUIRED: u32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    Selected(u32),
    Refused(u32),
    /// A server too old to negotiate at all.
    Legacy,
}

/// Asks the RDP server on `port` how clients log in.
pub async fn probe(ip: IpAddr, port: u16) -> Option<Rdp> {
    let connect = || TcpStream::connect(crate::scope::socket(ip, port));
    let mut stream = connect().await.ok()?;
    // Offering TLS alone shows whether the server insists on NLA.
    let security = match negotiate(&mut stream, PROTOCOL_TLS).await? {
        Answer::Selected(PROTOCOL_TLS) => RdpSecurity::Tls,
        Answer::Refused(CREDSSP_REQUIRED) => {
            stream = connect().await.ok()?;
            if negotiate(&mut stream, PROTOCOL_TLS | PROTOCOL_CREDSSP).await?
                != Answer::Selected(PROTOCOL_CREDSSP)
            {
                return None;
            }
            RdpSecurity::Nla
        }
        Answer::Selected(0)
        | Answer::Legacy
        | Answer::Refused(TLS_NOT_ALLOWED | TLS_CERTIFICATE_MISSING) => {
            return Some(Rdp {
                security: RdpSecurity::Standard,
                certificate: None,
            });
        }
        Answer::Selected(_) | Answer::Refused(_) => return None,
    };
    let certificate = tls::handshake(stream, ip)
        .await
        .and_then(|(_, certificate)| certificate);
    Some(Rdp {
        security,
        certificate,
    })
}

/// An X.224 connection request carrying an RDP negotiation request for `protocols`.
fn request(protocols: u32) -> Vec<u8> {
    let mut out = vec![3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0];
    out.extend_from_slice(&protocols.to_le_bytes());
    out
}

async fn negotiate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    protocols: u32,
) -> Option<Answer> {
    stream.write_all(&request(protocols)).await.ok()?;
    let mut tpkt = [0; 4];
    stream.read_exact(&mut tpkt).await.ok()?;
    if tpkt[0] != 3 {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([tpkt[2], tpkt[3]])).checked_sub(4)?;
    let mut x224 = vec![0; length];
    stream.read_exact(&mut x224).await.ok()?;
    parse(&x224)
}

fn parse(x224: &[u8]) -> Option<Answer> {
    const CONNECTION_CONFIRM: u8 = 0xd0;
    if x224.get(1).map(|code| code & 0xf0) != Some(CONNECTION_CONFIRM) {
        return None;
    }
    let Some(negotiation) = x224.get(7..15) else {
        return Some(Answer::Legacy);
    };
    let value = u32::from_le_bytes(negotiation[4..8].try_into().ok()?);
    match negotiation[0] {
        NEGOTIATION_RESPONSE => Some(Answer::Selected(value)),
        NEGOTIATION_FAILURE => Some(Answer::Refused(value)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    fn confirm(kind: u8, value: u32) -> Vec<u8> {
        let mut out = vec![3, 0, 0, 19, 14, 0xd0, 0, 0, 0x12, 0x34, 0, kind, 0, 8, 0];
        out.extend_from_slice(&value.to_le_bytes());
        out
    }

    async fn serve(replies: Vec<Vec<u8>>) -> (u16, tokio::task::JoinHandle<Vec<u32>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let mut offered = Vec::new();
            for reply in replies {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0; 19];
                socket.read_exact(&mut request).await.unwrap();
                offered.push(u32::from_le_bytes(request[15..19].try_into().unwrap()));
                socket.write_all(&reply).await.unwrap();
            }
            offered
        });
        (port, server)
    }

    #[test]
    fn requests_are_connection_requests() {
        let request = request(PROTOCOL_TLS);
        assert_eq!(request.len(), 19);
        assert_eq!(usize::from(request[3]), request.len());
        assert_eq!(usize::from(request[4]), request.len() - 5);
        assert_eq!(request[11], 1);
    }

    #[test]
    fn confirmations_are_read() {
        assert_eq!(parse(&confirm(2, 1)[4..]), Some(Answer::Selected(1)));
        assert_eq!(parse(&confirm(3, 5)[4..]), Some(Answer::Refused(5)));
        assert_eq!(parse(&[6, 0xd0, 0, 0, 0x12, 0x34, 0]), Some(Answer::Legacy));
        assert_eq!(parse(&[6, 0xe0, 0, 0, 0, 0, 0]), None);
    }

    #[tokio::test]
    async fn servers_that_insist_on_nla_are_asked_again() {
        let (port, server) = serve(vec![confirm(3, CREDSSP_REQUIRED), confirm(2, 2)]).await;
        let rdp = probe(std::net::Ipv4Addr::LOCALHOST.into(), port)
            .await
            .unwrap();
        assert_eq!(rdp.security, RdpSecurity::Nla);
        assert_eq!(rdp.certificate, None);
        assert_eq!(server.await.unwrap(), [1, 3]);
    }

    #[tokio::test]
    async fn certificates_name_the_computer() {
        use std::sync::Arc;

        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "DESKTOP-1");
        let certificate = params.self_signed(&key).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 19];
            socket.read_exact(&mut request).await.unwrap();
            socket.write_all(&confirm(2, PROTOCOL_TLS)).await.unwrap();
            let _ = acceptor.accept(socket).await;
        });
        let rdp = probe(std::net::Ipv4Addr::LOCALHOST.into(), port)
            .await
            .unwrap();
        assert_eq!(rdp.security, RdpSecurity::Tls);
        assert_eq!(rdp.certificate.unwrap().subject, "DESKTOP-1");
    }

    #[tokio::test]
    async fn old_servers_use_standard_security() {
        let (port, _server) = serve(vec![vec![3, 0, 0, 11, 6, 0xd0, 0, 0, 0x12, 0x34, 0]]).await;
        let rdp = probe(std::net::Ipv4Addr::LOCALHOST.into(), port).await;
        assert_eq!(rdp.unwrap().security, RdpSecurity::Standard);
    }

    #[tokio::test]
    async fn other_protocols_are_no_rdp() {
        let (port, _server) = serve(vec![b"SSH-2.0-OpenSSH_9.6\r\n".to_vec()]).await;
        assert_eq!(
            probe(std::net::Ipv4Addr::LOCALHOST.into(), port).await,
            None
        );
    }
}
