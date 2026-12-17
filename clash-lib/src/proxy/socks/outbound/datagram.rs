use std::{
    net::{IpAddr, SocketAddr},
    pin::Pin,
    task::{Context, Poll},
};

use futures::{Sink, SinkExt, Stream, StreamExt};
use tracing::{debug, trace};

use crate::{
    proxy::{
        AnyDatagram, AnyStream,
        datagram::UdpPacket,
        socks::inbound::{decode_datagram, encode_datagram},
    },
    session::SocksAddr,
};

pub(crate) struct Socks5Datagram {
    // hold the socket to keep it alive and drop it when this is dropped
    _socket: AnyStream,
    remote: SocketAddr,
    // None: the server returned an unspecified BND.ADDR, so only the port is
    // checked.
    relay_ip: Option<IpAddr>,
    inner: AnyDatagram,
}

impl Socks5Datagram {
    pub(crate) fn new(
        socket: AnyStream,
        remote: SocketAddr,
        relay_ip: Option<IpAddr>,
        inner: AnyDatagram,
    ) -> Self {
        Self {
            _socket: socket,
            remote,
            relay_ip: relay_ip.map(|ip| ip.to_canonical()),
            inner,
        }
    }

    fn is_from_relay(&self, src: &SocksAddr) -> bool {
        src.port() == self.remote.port()
            && self.relay_ip.is_none_or(|ip| {
                src.ip().is_some_and(|src| ip == src.to_canonical())
            })
    }
}

impl Drop for Socks5Datagram {
    fn drop(&mut self) {
        // this should drop the inner socket too.
        // https://datatracker.ietf.org/doc/html/rfc1928
        // A UDP association terminates when the TCP connection that the UDP
        // ASSOCIATE request arrived on terminates.
        // ideally we should be able to shutdown the UDP association
        // when the TCP connection is closed, but we don't have a way to do that
        // as there is no close() method on UdpSocket.
        trace!("UDP relay to {} closed, closing socket", self.remote);
    }
}

impl Sink<UdpPacket> for Socks5Datagram {
    type Error = std::io::Error;

    fn poll_ready(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let pin = self.get_mut();
        pin.inner.poll_ready_unpin(cx)
    }

    fn start_send(self: Pin<&mut Self>, item: UdpPacket) -> Result<(), Self::Error> {
        let remote = self.remote;
        trace!(
            "sending UDP packet to {}, item dst: {}",
            remote, item.dst_addr
        );
        let pin = self.get_mut();
        let data = encode_datagram(&item.data, &item.dst_addr);
        pin.inner.start_send_unpin(UdpPacket::new(
            data,
            SocksAddr::any_ipv4(),
            remote.into(),
        ))
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let pin = self.get_mut();
        pin.inner.poll_flush_unpin(cx)
    }

    fn poll_close(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let pin = self.get_mut();
        pin.inner.poll_close_unpin(cx)
    }
}

impl Stream for Socks5Datagram {
    type Item = UdpPacket;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let pin = self.get_mut();
        while let Some(packet) = std::task::ready!(pin.inner.poll_next_unpin(cx)) {
            let from = packet.src_addr;
            if !pin.is_from_relay(&from) {
                trace!("dropping UDP packet from {from}: not the relay");
                continue;
            }
            match decode_datagram(&packet.data) {
                Ok((src, data)) => {
                    trace!("received UDP packet from {src} to {from}");
                    return Poll::Ready(Some(UdpPacket::new(data, src, from)));
                }
                Err(e) => debug!("dropping SOCKS5 UDP packet: {e}"),
            }
        }
        Poll::Ready(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        app::{dns::ThreadSafeDNSResolver, net::OutboundInterface},
        common::socket_mark::SocketMark,
        proxy::{
            Connected, ConnectedDatagram, ConnectedStream, OutboundHandler,
            datagram::PacketDatagram,
            direct::datagram::DirectUdpIo,
            socks::outbound::{Handler, HandlerOptions},
            utils::{RemoteConnector, test_utils::noop::NoopResolver},
        },
        session::Session,
    };
    use std::{io, sync::Arc, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UdpSocket,
    };

    async fn datagram(
        remote: SocketAddr,
        relay_ip: Option<IpAddr>,
    ) -> io::Result<(Socks5Datagram, SocketAddr)> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let local = socket.local_addr()?;
        let io = DirectUdpIo::new(socket, Arc::new(NoopResolver));
        let datagram = Socks5Datagram::new(
            Box::new(tokio::io::duplex(1).0),
            remote,
            relay_ip,
            Box::new(PacketDatagram::new(io)),
        );
        Ok((datagram, local))
    }

    #[tokio::test]
    async fn skips_bad_and_non_relay_packets() -> anyhow::Result<()> {
        let relay = UdpSocket::bind("127.0.0.1:0").await?;
        let other = UdpSocket::bind("127.0.0.1:0").await?;
        let relay_addr = relay.local_addr()?;
        let (mut d, local) = datagram(relay_addr, Some(relay_addr.ip())).await?;

        let good = [0u8, 0, 0, 0x01, 1, 2, 3, 4, 0, 53, b'o', b'k'];
        other.send_to(&good, local).await?;
        relay.send_to(&[0, 0, 1], local).await?;
        relay.send_to(&good, local).await?;

        let pkt = tokio::time::timeout(Duration::from_secs(5), d.next())
            .await?
            .ok_or_else(|| anyhow::anyhow!("closed"))?;
        assert_eq!(pkt.data, b"ok");
        assert_eq!(pkt.src_addr, SocksAddr::Ip("1.2.3.4:53".parse()?));
        Ok(())
    }

    #[tokio::test]
    async fn relay_check_ignores_scope_and_unspecified_ip() -> anyhow::Result<()> {
        let from = |addr: &str| addr.parse().map(SocksAddr::Ip);

        let (d, _) =
            datagram("[fe80::1]:1080".parse()?, Some("fe80::1".parse()?)).await?;
        assert!(d.is_from_relay(&from("[fe80::1%3]:1080")?));
        assert!(!d.is_from_relay(&from("[fe80::1%3]:1081")?));
        assert!(!d.is_from_relay(&from("[fe80::2]:1080")?));

        let (d, _) = datagram("1.2.3.4:1080".parse()?, None).await?;
        assert!(d.is_from_relay(&from("5.6.7.8:1080")?));
        assert!(!d.is_from_relay(&from("1.2.3.4:1081")?));
        Ok(())
    }

    /// Connects to a SOCKS5 server whose UDP relay is at `relay`.
    #[derive(Debug)]
    struct Hop {
        relay: SocketAddr,
        carries_udp: bool,
    }

    #[async_trait::async_trait]
    impl RemoteConnector for Hop {
        async fn connect_stream(
            &self,
            _: ThreadSafeDNSResolver,
            _: &str,
            _: u16,
            _: Option<&OutboundInterface>,
            _: Option<SocketMark>,
        ) -> io::Result<ConnectedStream> {
            let (client, mut server) = tokio::io::duplex(1024);
            let port = self.relay.port().to_be_bytes();
            tokio::spawn(async move {
                server.read_exact(&mut [0; 3]).await?;
                server.write_all(&[5, 0]).await?;
                server.read_exact(&mut [0; 10]).await?;
                server
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, port[0], port[1]])
                    .await?;
                server.read_u8().await
            });
            Ok(Connected::new(Box::new(client), "hop"))
        }

        async fn connect_datagram(
            &self,
            _: ThreadSafeDNSResolver,
            destination: SocksAddr,
            _: Option<&OutboundInterface>,
            _: Option<SocketMark>,
        ) -> io::Result<ConnectedDatagram> {
            assert_eq!(destination, SocksAddr::Ip(self.relay));
            if !self.carries_udp {
                return Err(io::Error::other("no udp"));
            }
            let socket = UdpSocket::bind("127.0.0.1:0").await?;
            let io = DirectUdpIo::new(socket, Arc::new(NoopResolver));
            Ok(Connected::new(Box::new(PacketDatagram::new(io)), "hop"))
        }
    }

    #[tokio::test]
    async fn datagrams_use_the_hop_before() -> anyhow::Result<()> {
        let relay = UdpSocket::bind("127.0.0.1:0").await?;
        let handler = Handler::new(HandlerOptions::default());
        let session = Session {
            destination: SocksAddr::Ip("1.2.3.4:53".parse()?),
            ..Default::default()
        };
        let mut hop = Hop {
            relay: relay.local_addr()?,
            carries_udp: true,
        };
        let mut d = handler
            .connect_datagram_with_connector(&session, Arc::new(NoopResolver), &hop)
            .await?
            .io;
        d.send(UdpPacket::new(
            b"hi".to_vec(),
            SocksAddr::any_ipv4(),
            session.destination.clone(),
        ))
        .await?;
        let mut buf = [0; 32];
        let n = tokio::time::timeout(Duration::from_secs(5), relay.recv(&mut buf))
            .await??;
        assert_eq!(buf[..n], [0, 0, 0, 1, 1, 2, 3, 4, 0, 53, b'h', b'i']);

        hop.carries_udp = false;
        assert!(
            handler
                .connect_datagram_with_connector(
                    &session,
                    Arc::new(NoopResolver),
                    &hop
                )
                .await
                .is_err()
        );
        Ok(())
    }
}
