//! NetBIOS node status: Windows machines and Samba servers say their computer name and
//! workgroup when asked on UDP port 137.

use std::net::Ipv4Addr;
use std::time::Duration;

use tokio::net::UdpSocket;

use crate::host::{Mac, NetBios};

const PORT: u16 = 137;

/// A node status query for the wildcard name `*`.
pub fn request(transaction: u16) -> Vec<u8> {
    let mut packet = Vec::with_capacity(50);
    packet.extend_from_slice(&transaction.to_be_bytes());
    // Flags 0, one question, no answers or other records.
    packet.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    packet.push(32);
    let mut name = [0u8; 16];
    name[0] = b'*';
    for byte in name {
        packet.push(b'A' + (byte >> 4));
        packet.push(b'A' + (byte & 0x0f));
    }
    packet.push(0);
    // Type NBSTAT, class IN.
    packet.extend_from_slice(&[0x00, 0x21, 0x00, 0x01]);
    packet
}

/// Reads a node status response.
pub fn parse(packet: &[u8]) -> Option<NetBios> {
    let mut at = 12;
    // The answer's name: labels, or a pointer to the question's.
    loop {
        let length = *packet.get(at)?;
        if length & 0xc0 == 0xc0 {
            at += 2;
            break;
        }
        at += 1;
        if length == 0 {
            break;
        }
        at += usize::from(length);
    }
    // Type, class, time to live and data length.
    at += 10;
    let count = usize::from(*packet.get(at)?);
    at += 1;
    let mut name = None;
    let mut group = None;
    for _ in 0..count {
        let entry = packet.get(at..at + 18)?;
        at += 18;
        let text = String::from_utf8_lossy(&entry[..15]).trim().to_owned();
        let suffix = entry[15];
        let is_group = entry[16] & 0x80 != 0;
        if suffix != 0x00 || text.is_empty() {
            continue;
        }
        if is_group {
            group.get_or_insert(text);
        } else {
            name.get_or_insert(text);
        }
    }
    let mac = packet
        .get(at..at + 6)
        .map(|bytes| Mac(bytes.try_into().unwrap_or_default()))
        .filter(|mac| !mac.is_zero());
    Some(NetBios {
        name: name?,
        group,
        mac,
    })
}

/// Asks `ip` for its NetBIOS names.
pub async fn query(ip: Ipv4Addr, timeout: Duration) -> Option<NetBios> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.ok()?;
    let transaction = u16::from(ip.octets()[3]) << 8 | 0x48;
    socket
        .send_to(&request(transaction), (ip, PORT))
        .await
        .ok()?;
    let mut buffer = [0; 1024];
    let receive = async {
        loop {
            let (length, from) = socket.recv_from(&mut buffer).await.ok()?;
            if from.ip() == ip && buffer[..2] == transaction.to_be_bytes() {
                return Some(length);
            }
        }
    };
    let length = tokio::time::timeout(timeout, receive).await.ok()??;
    parse(&buffer[..length])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, suffix: u8, group: bool) -> Vec<u8> {
        let mut entry = format!("{name:<15}").into_bytes();
        entry.push(suffix);
        entry.extend_from_slice(&[if group { 0x84 } else { 0x04 }, 0x00]);
        entry
    }

    fn response(entries: &[Vec<u8>], mac: [u8; 6]) -> Vec<u8> {
        let mut packet = request(7);
        packet[2] = 0x84;
        packet[5] = 0;
        packet[7] = 1;
        packet.extend_from_slice(&[0, 0, 0, 0]);
        packet.extend_from_slice(&[0, 100]);
        packet.push(u8::try_from(entries.len()).unwrap());
        for entry in entries {
            packet.extend_from_slice(entry);
        }
        packet.extend_from_slice(&mac);
        packet
    }

    #[test]
    fn requests_encode_the_wildcard_name() {
        let packet = request(0x1234);
        assert_eq!(&packet[..2], &[0x12, 0x34]);
        assert_eq!(packet.len(), 50);
        assert_eq!(&packet[13..15], b"CK");
        assert_eq!(&packet[15..17], b"AA");
    }

    #[test]
    fn responses_name_the_computer_and_its_workgroup() {
        let packet = response(
            &[
                entry("DESKTOP-7Q2", 0x00, false),
                entry("DESKTOP-7Q2", 0x20, false),
                entry("WORKGROUP", 0x00, true),
            ],
            [0x00, 0x15, 0x5d, 0x01, 0x02, 0x03],
        );
        let netbios = parse(&packet).unwrap();
        assert_eq!(netbios.name, "DESKTOP-7Q2");
        assert_eq!(netbios.group.as_deref(), Some("WORKGROUP"));
        assert_eq!(netbios.mac.unwrap().to_string(), "00:15:5d:01:02:03");
    }

    #[test]
    fn samba_hides_its_address_and_junk_is_refused() {
        let packet = response(&[entry("NAS", 0x00, false)], [0; 6]);
        assert_eq!(parse(&packet).unwrap().mac, None);
        assert_eq!(parse(&[0; 10]), None);
        let nameless = response(&[entry("WORKGROUP", 0x00, true)], [0; 6]);
        assert_eq!(parse(&nameless), None);
    }
}
