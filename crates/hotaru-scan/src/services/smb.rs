//! What an SMB server is: the dialect it speaks, whether it insists on signing, and what the
//! NTLM challenge of an anonymous session setup says about the computer. No credentials are
//! sent: the exchange stops at the challenge.

use std::net::IpAddr;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;

use crate::host::Smb;

const DIALECTS: &[u16] = &[0x0202, 0x0210, 0x0300, 0x0302, 0x0311];
const HEADER: usize = 64;
const NEGOTIATE: u16 = 0;
const SESSION_SETUP: u16 = 1;
const STATUS_MORE_PROCESSING_REQUIRED: u32 = 0xc000_0016;
const SIGNING_REQUIRED: u16 = 0x02;
/// Larger answers are not what this probe asked for.
const MAX_MESSAGE: usize = 64 * 1024;
const NTLMSSP: &[u8] = b"NTLMSSP\0";

/// Asks the SMB server on `port` what it is.
pub async fn probe(ip: IpAddr, port: u16) -> Option<Smb> {
    let mut stream = TcpStream::connect(crate::scope::socket(ip, port))
        .await
        .ok()?;
    exchange(&mut stream).await
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> Option<Smb> {
    let negotiated = call(stream, &negotiate_request()).await?;
    let mut smb = parse_negotiate(&negotiated)?;
    if let Some(challenge) = call(stream, &session_setup_request()).await
        && status(&challenge) == Some(STATUS_MORE_PROCESSING_REQUIRED)
        && let Some(at) = challenge
            .windows(NTLMSSP.len())
            .position(|window| window == NTLMSSP)
    {
        describe_challenge(&challenge[at..], &mut smb);
    }
    Some(smb)
}

/// Sends one SMB2 message and reads one back, each framed by a four-byte length.
async fn call<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    message: &[u8],
) -> Option<Vec<u8>> {
    let length = u32::try_from(message.len()).ok()?;
    let mut framed = length.to_be_bytes().to_vec();
    framed.extend_from_slice(message);
    stream.write_all(&framed).await.ok()?;
    let mut prefix = [0; 4];
    stream.read_exact(&mut prefix).await.ok()?;
    let length = usize::try_from(u32::from_be_bytes([0, prefix[1], prefix[2], prefix[3]])).ok()?;
    if prefix[0] != 0 || length > MAX_MESSAGE {
        return None;
    }
    let mut reply = vec![0; length];
    stream.read_exact(&mut reply).await.ok()?;
    reply.starts_with(b"\xfeSMB").then_some(reply)
}

fn header(command: u16, message_id: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER);
    out.extend_from_slice(b"\xfeSMB");
    out.extend_from_slice(&64_u16.to_le_bytes());
    out.extend_from_slice(&[0; 6]);
    out.extend_from_slice(&command.to_le_bytes());
    out.extend_from_slice(&1_u16.to_le_bytes());
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&message_id.to_le_bytes());
    out.resize(HEADER, 0);
    out
}

fn negotiate_request() -> Vec<u8> {
    let mut out = header(NEGOTIATE, 0);
    let dialects_end = HEADER + 36 + DIALECTS.len() * 2;
    let contexts_at = dialects_end.next_multiple_of(8);
    out.extend_from_slice(&36_u16.to_le_bytes());
    out.extend_from_slice(&u16::try_from(DIALECTS.len()).unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&1_u16.to_le_bytes());
    out.extend_from_slice(&[0; 6]);
    out.extend_from_slice(b"hotaru-scan-gui!");
    out.extend_from_slice(&u32::try_from(contexts_at).unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&2_u16.to_le_bytes());
    out.extend_from_slice(&[0; 2]);
    for dialect in DIALECTS {
        out.extend_from_slice(&dialect.to_le_bytes());
    }
    // SMB 3.1.1 requires a pre-authentication integrity context; the cipher list is customary.
    let mut preauth = vec![1, 0, 32, 0, 1, 0];
    preauth.extend_from_slice(&[0x5a; 32]);
    let ciphers = [2, 0, 2, 0, 1, 0];
    for (kind, data) in [(1_u16, &preauth[..]), (2, &ciphers[..])] {
        out.resize(out.len().next_multiple_of(8), 0);
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&u16::try_from(data.len()).unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(data);
    }
    out
}

fn session_setup_request() -> Vec<u8> {
    let token = spnego(&ntlm_negotiate());
    let mut out = header(SESSION_SETUP, 1);
    out.extend_from_slice(&25_u16.to_le_bytes());
    out.extend_from_slice(&[0, 1]);
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&u16::try_from(HEADER + 24).unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&u16::try_from(token.len()).unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&token);
    out
}

/// An NTLM NEGOTIATE message asking for the target's names and version.
fn ntlm_negotiate() -> Vec<u8> {
    const UNICODE: u32 = 0x0000_0001;
    const REQUEST_TARGET: u32 = 0x0000_0004;
    const NTLM: u32 = 0x0000_0200;
    const ALWAYS_SIGN: u32 = 0x0000_8000;
    const EXTENDED_SESSION_SECURITY: u32 = 0x0008_0000;
    const VERSION: u32 = 0x0200_0000;
    const KEY_128: u32 = 0x2000_0000;
    const KEY_56: u32 = 0x8000_0000;
    let flags = UNICODE
        | REQUEST_TARGET
        | NTLM
        | ALWAYS_SIGN
        | EXTENDED_SESSION_SECURITY
        | VERSION
        | KEY_128
        | KEY_56;
    let mut out = NTLMSSP.to_vec();
    out.extend_from_slice(&1_u32.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&[0; 16]);
    out.extend_from_slice(&[6, 1, 0xb1, 0x1d, 0, 0, 0, 15]);
    out
}

/// `token` wrapped in a SPNEGO `NegTokenInit` that offers NTLM.
fn spnego(token: &[u8]) -> Vec<u8> {
    const SPNEGO_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
    const NTLM_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a];
    let mech_types = der(0xa0, &der(0x30, &der(0x06, NTLM_OID)));
    let mech_token = der(0xa2, &der(0x04, token));
    let init = der(0xa0, &der(0x30, &[mech_types, mech_token].concat()));
    der(0x60, &[der(0x06, SPNEGO_OID), init].concat())
}

/// A DER element with a short-form length, which every element here fits.
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag, u8::try_from(content.len()).unwrap_or(0x7f)];
    out.extend_from_slice(content);
    out
}

fn status(message: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(message.get(8..12)?.try_into().ok()?))
}

fn u16_at(raw: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(raw.get(at..at + 2)?.try_into().ok()?))
}

fn parse_negotiate(message: &[u8]) -> Option<Smb> {
    if status(message)? != 0 || u16_at(message, 12)? != NEGOTIATE {
        return None;
    }
    let body = message.get(HEADER..)?;
    let security_mode = u16_at(body, 2)?;
    let dialect = match u16_at(body, 4)? {
        0x0202 => "2.0.2",
        0x0210 => "2.1",
        0x0300 => "3.0",
        0x0302 => "3.0.2",
        0x0311 => "3.1.1",
        _ => return None,
    };
    Some(Smb {
        dialect: dialect.to_owned(),
        signing_required: security_mode & SIGNING_REQUIRED != 0,
        ..Smb::default()
    })
}

/// Fills in what an NTLM CHALLENGE message says about the server.
fn describe_challenge(ntlm: &[u8], smb: &mut Smb) {
    const NEGOTIATE_VERSION: u32 = 0x0200_0000;
    if ntlm.get(8..12) != Some(&2_u32.to_le_bytes()[..]) {
        return;
    }
    let Some(flags) = ntlm.get(20..24).and_then(|raw| raw.try_into().ok()) else {
        return;
    };
    if u32::from_le_bytes(flags) & NEGOTIATE_VERSION != 0
        && let Some(&[major, minor, low, high]) = ntlm.get(48..52)
    {
        let build = u16::from_le_bytes([low, high]);
        // Samba answers with a made-up version and no build.
        if build != 0 {
            smb.windows = Some(format!("{major}.{minor} build {build}"));
        }
    }
    let info = (|| {
        let length = usize::from(u16_at(ntlm, 40)?);
        let offset =
            usize::try_from(u32::from_le_bytes(ntlm.get(44..48)?.try_into().ok()?)).ok()?;
        ntlm.get(offset..offset + length)
    })();
    let mut pairs = info.unwrap_or_default();
    while let (Some(id), Some(length)) = (u16_at(pairs, 0), u16_at(pairs, 2)) {
        let end = 4 + usize::from(length);
        let Some(value) = pairs.get(4..end) else {
            break;
        };
        match id {
            0 => break,
            1 => smb.computer = utf16(value),
            2 => smb.domain = utf16(value),
            3 => smb.dns_name = utf16(value),
            _ => {}
        }
        pairs = &pairs[end..];
    }
}

fn utf16(raw: &[u8]) -> Option<String> {
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .collect();
    let text = super::http::clip(&String::from_utf16_lossy(&units), 80);
    (!text.is_empty()).then_some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(command: u16, status: u32, body: &[u8]) -> Vec<u8> {
        let mut out = header(command, 0);
        out[8..12].copy_from_slice(&status.to_le_bytes());
        out.extend_from_slice(body);
        out
    }

    fn negotiate_reply(dialect: u16, security_mode: u16) -> Vec<u8> {
        let mut body = vec![0; 65];
        body[0..2].copy_from_slice(&65_u16.to_le_bytes());
        body[2..4].copy_from_slice(&security_mode.to_le_bytes());
        body[4..6].copy_from_slice(&dialect.to_le_bytes());
        reply(NEGOTIATE, 0, &body)
    }

    fn pair(id: u16, text: &str) -> Vec<u8> {
        let value: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut out = id.to_le_bytes().to_vec();
        out.extend_from_slice(&u16::try_from(value.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&value);
        out
    }

    fn challenge(build: u16) -> Vec<u8> {
        let info = [
            pair(2, "WORKGROUP"),
            pair(1, "DESKTOP-1"),
            pair(3, "desktop-1.lan"),
            pair(7, "\u{1}\u{2}\u{3}\u{4}"),
            vec![0, 0, 0, 0],
        ]
        .concat();
        let mut out = NTLMSSP.to_vec();
        out.extend_from_slice(&2_u32.to_le_bytes());
        out.extend_from_slice(&[0; 8]);
        out.extend_from_slice(&0x0280_8205_u32.to_le_bytes());
        out.extend_from_slice(&[0; 16]);
        out.extend_from_slice(&u16::try_from(info.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&u16::try_from(info.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&56_u32.to_le_bytes());
        out.extend_from_slice(&[10, 0]);
        out.extend_from_slice(&build.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 15]);
        out.extend_from_slice(&info);
        out
    }

    #[test]
    fn negotiate_requests_offer_smb_3_1_1_properly() {
        let request = negotiate_request();
        assert_eq!(&request[..4], b"\xfeSMB");
        assert_eq!(u16_at(&request, HEADER + 2), Some(5));
        let contexts_at = u32::from_le_bytes(request[HEADER + 28..HEADER + 32].try_into().unwrap());
        assert_eq!(contexts_at, 112);
        assert_eq!(u16_at(&request, 112), Some(1));
        assert_eq!(u16_at(&request, 114), Some(38));
        assert_eq!(u16_at(&request, 160), Some(2));
        assert_eq!(request.len(), 174);
    }

    #[test]
    fn session_setups_carry_a_well_formed_spnego_token() {
        let request = session_setup_request();
        let token = &request[HEADER + 24..];
        assert_eq!(
            usize::from(u16_at(&request, HEADER + 14).unwrap()),
            token.len()
        );
        assert_eq!(token[0], 0x60);
        assert_eq!(usize::from(token[1]), token.len() - 2);
        assert!(token.ends_with(&ntlm_negotiate()));
        assert_eq!(ntlm_negotiate().len(), 40);
    }

    #[test]
    fn negotiate_replies_name_the_dialect() {
        let smb = parse_negotiate(&negotiate_reply(0x0311, 0x03)).unwrap();
        assert_eq!(smb.dialect, "3.1.1");
        assert!(smb.signing_required);
        assert!(
            !parse_negotiate(&negotiate_reply(0x0210, 0x01))
                .unwrap()
                .signing_required
        );
        assert_eq!(parse_negotiate(&negotiate_reply(0x02ff, 0x01)), None);
        assert_eq!(
            parse_negotiate(&reply(NEGOTIATE, 0xc000_0022, &[0; 65])),
            None
        );
        assert_eq!(parse_negotiate(&[0; 10]), None);
    }

    #[test]
    fn challenges_name_the_computer() {
        let mut smb = Smb::default();
        describe_challenge(&challenge(22631), &mut smb);
        assert_eq!(smb.computer.as_deref(), Some("DESKTOP-1"));
        assert_eq!(smb.domain.as_deref(), Some("WORKGROUP"));
        assert_eq!(smb.dns_name.as_deref(), Some("desktop-1.lan"));
        assert_eq!(smb.windows.as_deref(), Some("10.0 build 22631"));
        let mut samba = Smb::default();
        describe_challenge(&challenge(0), &mut samba);
        assert_eq!(samba.windows, None);
        assert_eq!(samba.computer.as_deref(), Some("DESKTOP-1"));
        let mut cut = Smb::default();
        describe_challenge(&challenge(1)[..60], &mut cut);
        assert_eq!(cut.computer, None);
    }

    #[tokio::test]
    async fn servers_are_asked_in_two_steps() {
        let (mut client, mut server) = tokio::io::duplex(8192);
        tokio::spawn(async move {
            let mut security = vec![0xa1, 0x00];
            security.extend_from_slice(&challenge(19045));
            let replies = [
                negotiate_reply(0x0302, 0x01),
                reply(
                    SESSION_SETUP,
                    STATUS_MORE_PROCESSING_REQUIRED,
                    &[&[9, 0, 0, 0, 72, 0][..], &security].concat(),
                ),
            ];
            for message in replies {
                let mut prefix = [0; 4];
                server.read_exact(&mut prefix).await.unwrap();
                let mut request = vec![0; usize::try_from(u32::from_be_bytes(prefix)).unwrap()];
                server.read_exact(&mut request).await.unwrap();
                let length = u32::try_from(message.len()).unwrap().to_be_bytes();
                server.write_all(&length).await.unwrap();
                server.write_all(&message).await.unwrap();
            }
        });
        let smb = exchange(&mut client).await.unwrap();
        assert_eq!(smb.dialect, "3.0.2");
        assert_eq!(smb.windows.as_deref(), Some("10.0 build 19045"));
    }

    #[tokio::test]
    async fn other_protocols_are_no_smb() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            let mut request = [0; 256];
            let _ = server.read(&mut request).await;
            let _ = server.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        });
        assert_eq!(exchange(&mut client).await, None);
    }
}
