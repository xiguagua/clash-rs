use crate::{Packet, packet::IpPacket};
use etherparse::PacketBuilder;
use log::{debug, trace};
use std::net::SocketAddr;
use tokio::sync::mpsc;

pub struct UdpPacket {
    pub data: Packet,
    /// src of the packet
    pub local_addr: SocketAddr,
    /// dst of the packet
    pub remote_addr: SocketAddr,
}
impl std::fmt::Debug for UdpPacket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpPacket")
            .field("local_addr", &self.local_addr)
            .field("remote_addr", &self.remote_addr)
            .field("data_len", &self.data().len())
            .finish()
    }
}

impl<T> From<(T, SocketAddr, SocketAddr)> for UdpPacket
where
    T: Into<Packet>,
{
    fn from((data, local_addr, remote_addr): (T, SocketAddr, SocketAddr)) -> Self {
        UdpPacket {
            data: data.into(),
            local_addr,
            remote_addr,
        }
    }
}

impl UdpPacket {
    pub fn data(&self) -> &[u8] {
        self.data.data()
    }
}

pub struct UdpSocket {
    inbound: mpsc::UnboundedReceiver<Packet>,
    outbound: mpsc::Sender<Packet>,
}

impl UdpSocket {
    pub fn new(
        inbound: mpsc::UnboundedReceiver<Packet>,
        outbound: mpsc::Sender<Packet>,
    ) -> Self {
        Self { inbound, outbound }
    }

    pub fn split(self) -> (SplitRead, SplitWrite) {
        let read = SplitRead { recv: self.inbound };
        let write = SplitWrite {
            send: self.outbound,
        };
        (read, write)
    }
}

pub struct SplitRead {
    recv: mpsc::UnboundedReceiver<Packet>,
}

impl SplitRead {
    /// The next valid datagram, or `None` once the stack is gone. Packets that
    /// cannot be parsed are skipped: anything on the TUN can send them.
    pub async fn recv(&mut self) -> Option<UdpPacket> {
        loop {
            let data = self.recv.recv().await?;
            match parse_datagram(data.data()) {
                Ok(packet) => return Some(packet),
                Err(e) => debug!("dropping UDP packet: {e}"),
            }
        }
    }
}

fn parse_datagram(data: &[u8]) -> Result<UdpPacket, &'static str> {
    let ip = IpPacket::new_checked(data).map_err(|_| "invalid IP packet")?;
    // Fragments are not reassembled; only the first one has a UDP header.
    if ip.is_fragment() {
        return Err("IP fragment");
    }
    let udp = smoltcp::wire::UdpPacket::new_checked(ip.payload())
        .map_err(|_| "invalid UDP header")?;

    let local_addr = SocketAddr::new(ip.src_addr(), udp.src_port());
    let remote_addr = SocketAddr::new(ip.dst_addr(), udp.dst_port());
    trace!("created UDP socket for {local_addr} <-> {remote_addr}");

    Ok(UdpPacket {
        data: Packet::new(udp.payload().to_vec()),
        local_addr,
        remote_addr,
    })
}

#[derive(Clone)]
pub struct SplitWrite {
    send: mpsc::Sender<Packet>,
}

impl SplitWrite {
    pub async fn send(&mut self, packet: UdpPacket) -> Result<(), std::io::Error> {
        if packet.data.data().is_empty() {
            return Ok(());
        }

        let builder = match (packet.local_addr, packet.remote_addr) {
            (SocketAddr::V4(src), SocketAddr::V4(dst)) => {
                PacketBuilder::ipv4(src.ip().octets(), dst.ip().octets(), 20)
                    .udp(src.port(), dst.port())
            }
            (SocketAddr::V6(src), SocketAddr::V6(dst)) => {
                PacketBuilder::ipv6(src.ip().octets(), dst.ip().octets(), 20)
                    .udp(src.port(), dst.port())
            }
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "UDP socket only supports IPv4 and IPv6",
                ));
            }
        };

        let mut ip_packet_writer =
            Vec::with_capacity(builder.size(packet.data.data().len()));
        builder
            .write(&mut ip_packet_writer, packet.data.data())
            .map_err(std::io::Error::other)?;

        // UDP is inherently unreliable — drop the packet if the outbound
        // channel is full rather than blocking the UDP handler task.
        match self.send.try_send(Packet::new(ip_packet_writer)) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Err(std::io::Error::other("packet outbound channel closed"))
            }
        }
    }
}
