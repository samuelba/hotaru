//! Reading a TLS certificate. The certificate is shown, never trusted: home devices mostly use
//! self-signed ones, and the point is to see what they say about themselves.

use std::net::Ipv4Addr;
use std::sync::{Arc, LazyLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use x509_parser::prelude::{FromDer as _, GeneralName, X509Certificate};

use crate::host::Tls;

/// Accepts any certificate. Only for inspection: nothing secret is ever sent over these
/// connections.
#[derive(Debug)]
struct Inspect(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for Inspect {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

static CONNECTOR: LazyLock<TlsConnector> = LazyLock::new(|| {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("ring supports the default TLS versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Inspect(provider)))
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
});

/// Opens TLS over `stream`, returning the session and the server's certificate.
pub async fn handshake(
    stream: TcpStream,
    ip: Ipv4Addr,
) -> Option<(TlsStream<TcpStream>, Option<Tls>)> {
    let name = ServerName::IpAddress(std::net::IpAddr::V4(ip).into());
    let session = CONNECTOR.connect(name, stream).await.ok()?;
    let certificate = session
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .and_then(|der| describe(der));
    Some((session, certificate))
}

/// What a DER certificate says about itself.
pub fn describe(der: &[u8]) -> Option<Tls> {
    let (_, certificate) = X509Certificate::from_der(der).ok()?;
    let common_name = |name: &x509_parser::x509::X509Name<'_>| {
        name.iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .map(str::to_owned)
            .or_else(|| {
                name.iter_organization()
                    .next()
                    .and_then(|org| org.as_str().ok())
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| name.to_string())
    };
    let names = certificate
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|extension| {
            extension
                .value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::DNSName(dns) => Some((*dns).to_owned()),
                    GeneralName::IPAddress(bytes) if bytes.len() == 4 => {
                        Some(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string())
                    }
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    Some(Tls {
        subject: common_name(certificate.subject()),
        issuer: common_name(certificate.issuer()),
        names,
        not_after: certificate.validity().not_after.timestamp(),
        self_signed: certificate.subject() == certificate.issuer(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn handshakes_read_the_servers_certificate() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["printer.local".to_owned()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Printer");
        let certificate = params.self_signed(&key).unwrap();
        let server = rustls::ServerConfig::builder_with_provider(Arc::new(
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
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut session = acceptor.accept(socket).await.unwrap();
            let mut request = [0; 256];
            let _ = session.read(&mut request).await;
            let _ = session.write_all(b"HTTP/1.0 200 OK\r\n\r\n").await;
            let _ = session.shutdown().await;
        });
        let stream = TcpStream::connect(address).await.unwrap();
        let (mut session, tls) = handshake(stream, Ipv4Addr::LOCALHOST).await.unwrap();
        let tls = tls.unwrap();
        assert_eq!(tls.subject, "Printer");
        assert_eq!(tls.names, ["printer.local"]);
        let response = crate::services::http::get(&mut session, "127.0.0.1", "/").await;
        assert_eq!(response.unwrap().status, 200);
    }

    #[test]
    fn self_signed_certificates_are_described() {
        let mut params =
            rcgen::CertificateParams::new(vec!["nas.local".to_owned(), "10.0.0.5".to_owned()])
                .unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "My NAS");
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = params.self_signed(&key).unwrap();
        let tls = describe(certificate.der()).unwrap();
        assert_eq!(tls.subject, "My NAS");
        assert_eq!(tls.issuer, "My NAS");
        assert!(tls.self_signed);
        assert_eq!(tls.names, ["nas.local", "10.0.0.5"]);
        assert!(tls.not_after > 0);
        assert_eq!(describe(b"not a certificate"), None);
    }
}
