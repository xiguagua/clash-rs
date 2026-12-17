//! UDP over TCP v2, as the server sees it.

use std::io;

use bytes::{Buf, BufMut, BytesMut};
use tokio_util::codec::{Decoder, Encoder};
use tracing::debug;

use crate::{
    proxy::datagram::UdpPacket,
    session::{SocksAddr, SocksAddrType},
};

/// The address types of UDP over TCP, by their value.
const FAMILIES: [u8; 3] =
    [SocksAddrType::V4, SocksAddrType::V6, SocksAddrType::DOMAIN];

/// `u16 length | payload`, after the address of the remote unless the stream
/// has a fixed destination.
pub(super) struct UotCodec {
    pub user: Option<String>,
    pub source: SocksAddr,
    pub destination: Option<SocksAddr>,
}

impl Decoder for UotCodec {
    type Error = io::Error;
    type Item = UdpPacket;

    fn decode(&mut self, src: &mut BytesMut) -> io::Result<Option<UdpPacket>> {
        let Some(&family) = src.first() else {
            return Ok(None);
        };
        let addr_len = if self.destination.is_some() {
            0
        } else {
            let atyp = *FAMILIES
                .get(family as usize)
                .ok_or_else(|| io::Error::other("invalid address family"))?;
            match SocksAddr::encoded_len(atyp, src)? {
                Some(len) => len,
                None => return Ok(None),
            }
        };
        let header_len = addr_len + 2;
        if src.len() < header_len {
            return Ok(None);
        }
        let data_len =
            u16::from_be_bytes([src[addr_len], src[addr_len + 1]]) as usize;
        let total = header_len + data_len;
        if src.len() < total {
            src.reserve(total - src.len());
            return Ok(None);
        }

        let mut packet = src.split_to(total);
        let destination = match &self.destination {
            Some(destination) => destination.clone(),
            None => {
                packet[0] = FAMILIES[family as usize];
                SocksAddr::peek_read(&packet[..addr_len])?
            }
        };
        packet.advance(header_len);
        Ok(Some(UdpPacket {
            data: packet.to_vec(),
            src_addr: self.source.clone(),
            dst_addr: destination,
            inbound_user: self.user.clone(),
        }))
    }
}

impl Encoder<UdpPacket> for UotCodec {
    type Error = io::Error;

    fn encode(&mut self, item: UdpPacket, dst: &mut BytesMut) -> io::Result<()> {
        let Ok(data_len) = u16::try_from(item.data.len()) else {
            debug!("dropping oversized udp packet: {} bytes", item.data.len());
            return Ok(());
        };
        if self.destination.is_none() {
            let start = dst.len();
            item.src_addr.write_buf(dst);
            dst[start] = match item.src_addr {
                SocksAddr::Ip(addr) if addr.is_ipv4() => 0,
                SocksAddr::Ip(_) => 1,
                SocksAddr::Domain(..) => 2,
            };
        }
        dst.put_u16(data_len);
        dst.put_slice(&item.data);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    fn source() -> SocksAddr {
        SocksAddr::from((Ipv4Addr::new(192, 0, 2, 1), 1000))
    }

    #[test]
    fn packets_carry_their_address() -> anyhow::Result<()> {
        let mut codec = UotCodec {
            user: Some("alice".to_owned()),
            source: source(),
            destination: None,
        };
        let frames: [(&[u8], SocksAddr); 3] = [
            (
                b"\x00\x01\x02\x03\x04\x00\x35\x00\x02hi",
                SocksAddr::from((Ipv4Addr::new(1, 2, 3, 4), 53)),
            ),
            (
                b"\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\x00\x35\x00\x02hi",
                SocksAddr::from((Ipv6Addr::LOCALHOST, 53)),
            ),
            (
                b"\x02\x04test\x00\x35\x00\x02hi",
                SocksAddr::Domain("test".to_owned(), 53),
            ),
        ];
        for (frame, address) in frames {
            for end in 0..frame.len() {
                let mut partial = BytesMut::from(&frame[..end]);
                assert!(codec.decode(&mut partial)?.is_none());
            }
            let mut buf = BytesMut::from(frame);
            let packet = codec
                .decode(&mut buf)?
                .ok_or_else(|| anyhow::anyhow!("no packet"))?;
            assert!(buf.is_empty());
            assert_eq!(packet.data, b"hi");
            assert_eq!(packet.src_addr, source());
            assert_eq!(packet.dst_addr, address);
            assert_eq!(packet.inbound_user.as_deref(), Some("alice"));

            let reply = UdpPacket::new(packet.data, address, source());
            codec.encode(reply, &mut buf)?;
            assert_eq!(&buf[..], frame);
        }
        assert!(codec.decode(&mut BytesMut::from(&b"\x03"[..])).is_err());
        Ok(())
    }

    #[test]
    fn a_fixed_destination_is_not_repeated() -> anyhow::Result<()> {
        let destination = SocksAddr::Domain("test".to_owned(), 53);
        let mut codec = UotCodec {
            user: Some("alice".to_owned()),
            source: source(),
            destination: Some(destination.clone()),
        };
        let mut buf = BytesMut::from(&b"\x00\x02hi"[..]);
        let packet = codec
            .decode(&mut buf)?
            .ok_or_else(|| anyhow::anyhow!("no packet"))?;
        assert_eq!(packet.src_addr, source());
        assert_eq!(packet.dst_addr, destination);
        assert_eq!(packet.inbound_user.as_deref(), Some("alice"));
        codec.encode(packet, &mut buf)?;
        assert_eq!(&buf[..], b"\x00\x02hi");
        Ok(())
    }
}
