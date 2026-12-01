//! Wake-on-LAN: a "magic packet" of six 0xff bytes and sixteen copies of the hardware address,
//! broadcast over UDP.

use std::net::{Ipv4Addr, SocketAddr};

use tokio::net::UdpSocket;

use crate::host::Mac;

pub const PORT: u16 = 9;

pub fn magic_packet(mac: Mac) -> [u8; 102] {
    let mut packet = [0xff; 102];
    for chunk in packet[6..].as_chunks_mut::<6>().0 {
        chunk.copy_from_slice(&mac.0);
    }
    packet
}

/// Sends the magic packet for `mac` to `broadcast`, by default the limited broadcast address.
pub async fn wake(mac: Mac, broadcast: Option<Ipv4Addr>) -> std::io::Result<()> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    socket.set_broadcast(true)?;
    let target = SocketAddr::from((broadcast.unwrap_or(Ipv4Addr::BROADCAST), PORT));
    socket.send_to(&magic_packet(mac), target).await?;
    Ok(())
}

/// The broadcast address of a subnet.
pub fn broadcast_of(address: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let host_bits = u32::MAX.checked_shr(u32::from(prefix)).unwrap_or(0);
    Ipv4Addr::from_bits(address.to_bits() | host_bits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_packet_repeats_the_address() {
        let mac = Mac([1, 2, 3, 4, 5, 6]);
        let packet = magic_packet(mac);
        assert_eq!(&packet[..6], &[0xff; 6]);
        assert_eq!(&packet[6..12], &mac.0);
        assert_eq!(&packet[96..], &mac.0);
    }

    #[test]
    fn broadcast_addresses_fill_the_host_bits() {
        let address = Ipv4Addr::new(192, 168, 1, 42);
        assert_eq!(broadcast_of(address, 24), Ipv4Addr::new(192, 168, 1, 255));
        assert_eq!(broadcast_of(address, 32), address);
        assert_eq!(broadcast_of(address, 0), Ipv4Addr::BROADCAST);
    }

    #[tokio::test]
    async fn the_packet_arrives() {
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = receiver.local_addr().unwrap().port();
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mac = Mac([9, 8, 7, 6, 5, 4]);
        sender
            .send_to(&magic_packet(mac), ("127.0.0.1", port))
            .await
            .unwrap();
        let mut buffer = [0; 200];
        let (length, _) = receiver.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..length], &magic_packet(mac));
    }
}
