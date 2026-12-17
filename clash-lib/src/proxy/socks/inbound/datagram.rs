use std::{
    io,
    net::{IpAddr, SocketAddr},
    task::{Context, Poll, ready},
};

use bytes::{BufMut, BytesMut};
use tokio::{io::ReadBuf, net::UdpSocket};
use tracing::trace;

use crate::{
    proxy::datagram::{PacketIo, UdpPacket, check_sent},
    session::SocksAddr,
};

// +----+------+------+----------+----------+----------+
// |RSV | FRAG | ATYP | DST.ADDR | DST.PORT |   DATA   |
// +----+------+------+----------+----------+----------+
// | 2  |  1   |  1   | Variable |    2     | Variable |
// +----+------+------+----------+----------+----------+
//
// The fields in the UDP request header are:
//
// o  RSV  Reserved X'0000'
// o  FRAG    Current fragment number
// o  ATYP    address type of following addresses:
// o  IP V4 address: X'01'
// o  DOMAINNAME: X'03'
// o  IP V6 address: X'04'
// o  DST.ADDR       desired destination address
// o  DST.PORT       desired destination port
// o  DATA     user data
pub fn encode_datagram(data: &[u8], addr: &SocksAddr) -> Vec<u8> {
    let mut dst = BytesMut::with_capacity(3 + addr.size() + data.len());
    dst.put_slice(&[0x0, 0x0, 0x0]);
    addr.write_buf(&mut dst);
    dst.put_slice(data);
    dst.into()
}

/// The address and the payload of one datagram.
pub fn decode_datagram(src: &[u8]) -> std::io::Result<(SocksAddr, Vec<u8>)> {
    if src.len() < 3 {
        return Err(std::io::Error::other("short SOCKS5 UDP header"));
    }
    if src[2] != 0 {
        return Err(std::io::Error::other("unsupported FRAG"));
    }
    let addr = SocksAddr::peek_read(&src[3..])?;
    let packet = src[3 + addr.size()..].to_vec();
    Ok((addr, packet))
}

/// UDP socket of a SOCKS5 association.
pub struct Socks5InboundIo {
    socket: UdpSocket,
    client_ip: IpAddr,
    buf: Vec<u8>,
}

impl Socks5InboundIo {
    /// Only datagrams from `client_ip` are accepted (RFC 1928). The port is
    /// not checked: clients often put the target, or a pre-NAT port, in the
    /// UDP ASSOCIATE request.
    pub fn new(socket: UdpSocket, client_ip: IpAddr) -> Self {
        Self {
            socket,
            client_ip: client_ip.to_canonical(),
            buf: vec![0; 65535],
        }
    }

    fn is_from_client(&self, src: SocketAddr) -> bool {
        src.ip().to_canonical() == self.client_ip
    }
}

impl PacketIo for Socks5InboundIo {
    type Outgoing = (Vec<u8>, SocketAddr);

    fn prepare(&mut self, pkt: UdpPacket) -> io::Result<Self::Outgoing> {
        match pkt.dst_addr {
            SocksAddr::Ip(client) => {
                Ok((encode_datagram(&pkt.data, &pkt.src_addr), client))
            }
            SocksAddr::Domain(..) => {
                Err(io::Error::other("SOCKS5 client must be an IP address"))
            }
        }
    }

    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        (data, client): &mut Self::Outgoing,
    ) -> Poll<io::Result<()>> {
        let n = ready!(self.socket.poll_send_to(cx, data, *client))?;
        Poll::Ready(check_sent(n, data.len()))
    }

    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<UdpPacket>> {
        loop {
            let mut buf = ReadBuf::new(&mut self.buf);
            let src = ready!(self.socket.poll_recv_from(cx, &mut buf))?;
            let len = buf.filled().len();
            if !self.is_from_client(src) {
                trace!("dropping SOCKS5 UDP packet from {src}: not the client");
                continue;
            }
            let (dst, data) = decode_datagram(&self.buf[..len])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            return Poll::Ready(Ok(UdpPacket::new(data, src.into(), dst)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::datagram::PacketDatagram;
    use futures::{SinkExt, StreamExt};
    use std::time::Duration;

    fn v4_packet(payload: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8, 0, 0, 0x01, 1, 2, 3, 4, 0, 53];
        buf.extend_from_slice(payload);
        buf
    }

    #[test]
    fn datagrams_round_trip_and_bad_ones_are_rejected() -> anyhow::Result<()> {
        let addr = SocksAddr::Domain("a.test".to_owned(), 53);
        let wire = encode_datagram(b"hello", &addr);
        assert_eq!(decode_datagram(&wire)?, (addr, b"hello".to_vec()));
        for bad in [
            &[0u8, 0][..],
            &[0, 0, 1, 1, 1, 2, 3, 4, 0, 53],
            &[0, 0, 0, 9],
            &[0, 0, 0, 3, 3, b'a', b'b', b'c'],
        ] {
            assert!(decode_datagram(bad).is_err());
        }
        Ok(())
    }

    #[tokio::test]
    async fn inbound_skips_bad_packets_and_accepts_any_client_port() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let other_port = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let client_ip = client.local_addr().unwrap().ip();
        let mut inbound =
            PacketDatagram::new(Socks5InboundIo::new(server, client_ip));

        client.send_to(&[0, 0, 1, 0x01], server_addr).await.unwrap();
        other_port
            .send_to(&v4_packet(b"ok"), server_addr)
            .await
            .unwrap();

        let pkt = tokio::time::timeout(Duration::from_secs(5), inbound.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pkt.data, b"ok");
        assert_eq!(
            pkt.src_addr,
            SocksAddr::Ip(other_port.local_addr().unwrap())
        );
    }

    #[tokio::test]
    async fn replies_go_to_the_client_and_never_to_a_domain() -> anyhow::Result<()> {
        let server = UdpSocket::bind("127.0.0.1:0").await?;
        let client = UdpSocket::bind("127.0.0.1:0").await?;
        let client_addr = client.local_addr()?;
        let mut inbound =
            PacketDatagram::new(Socks5InboundIo::new(server, client_addr.ip()));
        let remote = SocksAddr::Domain("a.test".to_owned(), 53);
        let reply = |to| UdpPacket::new(b"reply".to_vec(), remote.clone(), to);

        assert!(inbound.send(reply(remote.clone())).await.is_err());
        inbound.send(reply(client_addr.into())).await?;

        let mut buf = [0; 64];
        let n = tokio::time::timeout(Duration::from_secs(5), client.recv(&mut buf))
            .await??;
        assert_eq!(decode_datagram(&buf[..n])?, (remote, b"reply".to_vec()));
        Ok(())
    }

    #[tokio::test]
    async fn inbound_accepts_only_the_client_ip() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let inbound = Socks5InboundIo::new(server, "10.0.0.1".parse().unwrap());
        assert!(inbound.is_from_client("10.0.0.1:1234".parse().unwrap()));
        assert!(inbound.is_from_client("[::ffff:10.0.0.1]:1".parse().unwrap()));
        assert!(!inbound.is_from_client("10.0.0.2:1234".parse().unwrap()));
    }
}
