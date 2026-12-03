//! Asking a printer about itself with an IPP Get-Printer-Attributes request.

use std::net::IpAddr;

use tokio::net::TcpStream;

use super::http::{self, Lengthless};
use crate::host::Ipp;

/// Where IPP Everywhere printers listen, then where CUPS keeps its default printer.
const PATHS: &[&str] = &["/ipp/print", "/"];
const GET_PRINTER_ATTRIBUTES: u16 = 0x000b;
const REQUESTED: &[&str] = &[
    "printer-make-and-model",
    "printer-info",
    "printer-name",
    "printer-location",
    "printer-state",
];

mod tag {
    pub const OPERATION: u8 = 0x01;
    pub const END: u8 = 0x03;
    pub const ENUM: u8 = 0x23;
    pub const TEXT_WITH_LANGUAGE: u8 = 0x35;
    pub const NAME_WITH_LANGUAGE: u8 = 0x36;
    pub const TEXT: u8 = 0x41;
    pub const NAME: u8 = 0x42;
    pub const KEYWORD: u8 = 0x44;
    pub const URI: u8 = 0x45;
    pub const CHARSET: u8 = 0x47;
    pub const LANGUAGE: u8 = 0x48;
}

/// Asks the IPP server on `port` what printer it is.
pub async fn probe(ip: IpAddr, port: u16) -> Option<Ipp> {
    for path in PATHS {
        let mut stream = TcpStream::connect(crate::scope::socket(ip, port))
            .await
            .ok()?;
        if let Some(ipp) = ask(&mut stream, &crate::scope::url_host(ip), port, path).await {
            return Some(ipp);
        }
    }
    None
}

async fn ask(stream: &mut TcpStream, host: &str, port: u16, path: &str) -> Option<Ipp> {
    let body = request(&format!("ipp://{host}:{port}{path}"));
    let mut message = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: {}\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        http::user_agent(),
        body.len()
    )
    .into_bytes();
    message.extend_from_slice(&body);
    let raw = http::exchange(stream, &message, Lengthless::UntilClose).await?;
    let response = http::parse(&raw)?;
    if response.status != 200 {
        return None;
    }
    parse(&response.body)
}

fn request(printer_uri: &str) -> Vec<u8> {
    let mut out = vec![1, 1];
    out.extend_from_slice(&GET_PRINTER_ATTRIBUTES.to_be_bytes());
    out.extend_from_slice(&1_u32.to_be_bytes());
    out.push(tag::OPERATION);
    attribute(&mut out, tag::CHARSET, "attributes-charset", b"utf-8");
    attribute(
        &mut out,
        tag::LANGUAGE,
        "attributes-natural-language",
        b"en",
    );
    attribute(&mut out, tag::URI, "printer-uri", printer_uri.as_bytes());
    for (index, name) in REQUESTED.iter().enumerate() {
        let label = if index == 0 {
            "requested-attributes"
        } else {
            ""
        };
        attribute(&mut out, tag::KEYWORD, label, name.as_bytes());
    }
    out.push(tag::END);
    out
}

fn attribute(out: &mut Vec<u8>, tag: u8, name: &str, value: &[u8]) {
    out.push(tag);
    for part in [name.as_bytes(), value] {
        out.extend_from_slice(&u16::try_from(part.len()).unwrap_or(u16::MAX).to_be_bytes());
        out.extend_from_slice(part);
    }
}

/// The printer's answer, or nothing when it is no successful IPP response.
fn parse(raw: &[u8]) -> Option<Ipp> {
    let status = u16::from_be_bytes([*raw.get(2)?, *raw.get(3)?]);
    if !matches!(raw[0], 1 | 2) || status >= 0x0100 {
        return None;
    }
    let mut ipp = Ipp::default();
    let (mut info, mut queue) = (None, None);
    let mut cursor = Cursor { raw, at: 8 };
    loop {
        let tag = cursor.u8()?;
        if tag == tag::END {
            break;
        }
        if tag < 0x10 {
            continue;
        }
        let name = cursor.field()?;
        let value = cursor.field()?;
        // Further values of the same attribute come with an empty name: the first one is enough.
        if name.is_empty() {
            continue;
        }
        let slot = match name {
            b"printer-make-and-model" => &mut ipp.make_and_model,
            b"printer-info" => &mut info,
            b"printer-name" => &mut queue,
            b"printer-location" => &mut ipp.location,
            b"printer-state" => {
                ipp.state = state(tag, value);
                continue;
            }
            _ => continue,
        };
        *slot = text(tag, value);
    }
    ipp.name = info
        .or(queue)
        .filter(|name| Some(name) != ipp.make_and_model.as_ref());
    Some(ipp)
}

fn text(tag: u8, value: &[u8]) -> Option<String> {
    let value = match tag {
        tag::TEXT | tag::NAME => value,
        tag::TEXT_WITH_LANGUAGE | tag::NAME_WITH_LANGUAGE => {
            let mut cursor = Cursor { raw: value, at: 0 };
            cursor.field()?;
            cursor.field()?
        }
        _ => return None,
    };
    let text = http::clip(&String::from_utf8_lossy(value), 120);
    (!text.is_empty()).then_some(text)
}

fn state(tag: u8, value: &[u8]) -> Option<String> {
    if tag != tag::ENUM {
        return None;
    }
    let state = match u32::from_be_bytes(value.try_into().ok()?) {
        3 => "idle",
        4 => "printing",
        5 => "stopped",
        _ => return None,
    };
    Some(state.to_owned())
}

struct Cursor<'a> {
    raw: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn u8(&mut self) -> Option<u8> {
        let byte = *self.raw.get(self.at)?;
        self.at += 1;
        Some(byte)
    }

    /// A value preceded by its two-byte length.
    fn field(&mut self) -> Option<&'a [u8]> {
        let length = usize::from(u16::from_be_bytes([self.u8()?, self.u8()?]));
        let field = self.raw.get(self.at..self.at + length)?;
        self.at += length;
        Some(field)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::*;

    fn response(status: u16, attributes: &[(u8, &str, &[u8])]) -> Vec<u8> {
        let mut out = vec![1, 1];
        out.extend_from_slice(&status.to_be_bytes());
        out.extend_from_slice(&1_u32.to_be_bytes());
        out.push(tag::OPERATION);
        attribute(&mut out, tag::CHARSET, "attributes-charset", b"utf-8");
        out.push(0x04);
        for (tag, name, value) in attributes {
            attribute(&mut out, *tag, name, value);
        }
        out.push(tag::END);
        out
    }

    #[test]
    fn requests_ask_for_the_printer() {
        let request = request("ipp://10.0.0.5:631/ipp/print");
        assert_eq!(&request[..8], &[1, 1, 0, 0x0b, 0, 0, 0, 1]);
        assert!(request.ends_with(b"printer-state\x03"));
        assert_eq!(request[9], tag::CHARSET);
        let mut cursor = Cursor {
            raw: &request,
            at: 10,
        };
        assert_eq!(cursor.field(), Some(&b"attributes-charset"[..]));
        assert_eq!(cursor.field(), Some(&b"utf-8"[..]));
    }

    #[test]
    fn answers_describe_the_printer() {
        let mut localized = Vec::new();
        for part in [&b"en"[..], b"Office"] {
            localized.extend_from_slice(&u16::try_from(part.len()).unwrap().to_be_bytes());
            localized.extend_from_slice(part);
        }
        let raw = response(
            0,
            &[
                (tag::TEXT, "printer-make-and-model", b"Brother HL-L2350DW"),
                (tag::TEXT, "", b"second value"),
                (tag::NAME, "printer-name", b"BRW30055C"),
                (tag::TEXT_WITH_LANGUAGE, "printer-info", &localized),
                (tag::TEXT, "printer-location", b"Upstairs"),
                (tag::ENUM, "printer-state", &3_u32.to_be_bytes()),
                (tag::KEYWORD, "printer-kind", b"document"),
            ],
        );
        assert_eq!(
            parse(&raw),
            Some(Ipp {
                make_and_model: Some("Brother HL-L2350DW".to_owned()),
                name: Some("Office".to_owned()),
                location: Some("Upstairs".to_owned()),
                state: Some("idle".to_owned()),
            })
        );
    }

    #[test]
    fn names_that_repeat_the_model_are_left_out() {
        let raw = response(
            0,
            &[
                (tag::TEXT, "printer-make-and-model", b"HP LaserJet"),
                (tag::TEXT, "printer-info", b"HP LaserJet"),
            ],
        );
        assert_eq!(parse(&raw).unwrap().name, None);
    }

    #[test]
    fn errors_and_garbage_are_no_printer() {
        assert_eq!(parse(&response(0x0406, &[])), None);
        assert_eq!(parse(b"<html>"), None);
        assert_eq!(parse(b"\x01\x01\0\0\0\0\0\x01\x01"), None);
        let mut cut = response(0, &[(tag::TEXT, "printer-make-and-model", b"HP")]);
        cut.truncate(cut.len() - 3);
        assert_eq!(parse(&cut), None);
    }

    #[tokio::test]
    async fn printers_answer_over_http() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            // The first path is not found, the second one answers.
            for status in ["404 Not Found", "200 OK"] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0; 2048];
                let _ = socket.read(&mut request).await;
                let body = response(0, &[(tag::TEXT, "printer-make-and-model", b"Canon")]);
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/ipp\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
                    body.len()
                );
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(&body).await;
                let _ = socket.write_all(b"\r\n0\r\n\r\n").await;
            }
        });
        let ipp = probe(std::net::Ipv4Addr::LOCALHOST.into(), port).await;
        assert_eq!(ipp.unwrap().make_and_model.as_deref(), Some("Canon"));
    }
}
