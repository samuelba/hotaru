//! Dumps of the kernel's routing tables over netlink.

use std::io;

use netlink_packet_core::{NLM_F_DUMP, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload};
use netlink_packet_route::RouteNetlinkMessage;
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};

/// Every entry the kernel answers `request` with.
pub(crate) fn dump(request: RouteNetlinkMessage) -> io::Result<Vec<RouteNetlinkMessage>> {
    let mut socket = Socket::new(NETLINK_ROUTE)?;
    socket.bind_auto()?;
    socket.connect(&SocketAddr::new(0, 0))?;
    let mut message = NetlinkMessage::from(request);
    message.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    message.finalize();
    let mut buffer = vec![0; message.buffer_len()];
    message.serialize(&mut buffer);
    socket.send(&buffer, 0)?;

    let mut entries = Vec::new();
    loop {
        let (datagram, _) = socket.recv_from_full()?;
        if read_datagram(&datagram, &mut entries)? {
            return Ok(entries);
        }
    }
}

/// Collects the entries of one datagram; true once the dump is done.
fn read_datagram(mut datagram: &[u8], entries: &mut Vec<RouteNetlinkMessage>) -> io::Result<bool> {
    while datagram.len() >= 4 {
        let length = u32::from_ne_bytes([datagram[0], datagram[1], datagram[2], datagram[3]]);
        let length = usize::try_from(length).unwrap_or(usize::MAX);
        let message = datagram
            .get(..length)
            .filter(|_| length > 0)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "truncated netlink message")
            })?;
        let message = NetlinkMessage::<RouteNetlinkMessage>::deserialize(message)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        match message.payload {
            NetlinkPayload::Done(_) => return Ok(true),
            NetlinkPayload::Error(error) if error.code.is_some() => {
                return Err(io::Error::other(error.to_string()));
            }
            NetlinkPayload::InnerMessage(entry) => entries.push(entry),
            _ => {}
        }
        datagram = datagram
            .get(length.next_multiple_of(4)..)
            .unwrap_or_default();
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{DoneMessage, NetlinkHeader};
    use netlink_packet_route::neighbour::NeighbourMessage;

    use super::*;

    #[test]
    fn a_dump_reads_until_done() {
        let serialize = |payload| {
            let mut message = NetlinkMessage::new(NetlinkHeader::default(), payload);
            message.finalize();
            let mut bytes = vec![0; message.buffer_len()];
            message.serialize(&mut bytes);
            bytes
        };
        let new = || {
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(
                NeighbourMessage::default(),
            ))
        };
        let mut datagram = serialize(new());
        datagram.extend(serialize(new()));
        let mut entries = Vec::new();
        assert!(!read_datagram(&datagram, &mut entries).unwrap());
        assert_eq!(entries.len(), 2);
        let done = serialize(NetlinkPayload::Done(DoneMessage::default()));
        assert!(read_datagram(&done, &mut entries).unwrap());
        assert!(read_datagram(&datagram[..10], &mut entries).is_err());
    }
}
