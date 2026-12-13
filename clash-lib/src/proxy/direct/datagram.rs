use crate::{
    app::dns::ThreadSafeDNSResolver, common::errors::new_io_error,
    proxy::datagram::UdpPacket, session::SocksAddr,
};
use futures::{Sink, Stream, future::BoxFuture, ready};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Mutex as StdMutex,
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{io::ReadBuf, net::UdpSocket};

const UDP_DOMAIN_MAP_TTL: Duration = Duration::from_secs(60);
const UDP_DOMAIN_CACHE_TTL: Duration = Duration::from_secs(30);
const UDP_DOMAIN_CACHE_MAX: usize = 256;

#[must_use = "sinks do nothing unless polled"]
// TODO: maybe we should use abstract datagram IO interface instead of the
// Stream + Sink trait
pub struct OutboundDatagramImpl {
    inner: UdpSocket,
    /// Cached socket address family (`AF_INET6` vs `AF_INET`) to avoid two
    /// `getsockname` syscalls on every outgoing UDP packet.
    is_ipv6: Option<bool>,
    resolver: ThreadSafeDNSResolver,
    flushed: bool,
    pkt: Option<UdpPacket>,
    recv_buf: Vec<u8>,
    // real upstream IP → dst_addr of the most recent outgoing domain packet to
    // that IP; used in poll_next to translate src_addr back to dst_addr.
    ip_to_logical: HashMap<SocketAddr, (SocksAddr, Instant)>,
    last_logical_prune: Instant,
    // domain → (resolved IP, timestamp) cache so a stream of UDP packets to a
    // domain (e.g. Fake-IP / reverse-lookup QUIC flow) does not re-query the
    // resolver on every single packet.
    domain_to_ip: HashMap<String, (IpAddr, Instant)>,
    domain_cache_epoch: u64,
    /// In-flight DNS resolution future for the current queued packet on cache
    /// miss. Wrapped in `std::sync::Mutex` so `OutboundDatagramImpl` satisfies
    /// the `Sync` bound required by `InstrumentedDatagram`, while `poll_flush`
    /// accesses it lock-free via `Mutex::get_mut(&mut self)` without spawning a
    /// Tokio task.
    pending_dns: Option<StdMutex<BoxFuture<'static, io::Result<IpAddr>>>>,
    /// Resolved destination for the current queued packet; reused across
    /// `poll_send_to` retries so we never re-poll an already-completed future.
    resolved_dst: Option<SocketAddr>,
}

impl OutboundDatagramImpl {
    pub fn new(udp: UdpSocket, resolver: ThreadSafeDNSResolver) -> Self {
        let is_ipv6 = udp.local_addr().ok().map(|a| a.is_ipv6());
        Self {
            inner: udp,
            is_ipv6,
            resolver,
            flushed: true,
            pkt: None,
            recv_buf: vec![0u8; 65535],
            ip_to_logical: HashMap::new(),
            last_logical_prune: Instant::now(),
            domain_to_ip: HashMap::new(),
            domain_cache_epoch: crate::app::dns::current_dns_cache_epoch(),
            pending_dns: None,
            resolved_dst: None,
        }
    }
}

impl Sink<UdpPacket> for OutboundDatagramImpl {
    type Error = io::Error;

    fn poll_ready(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        if !self.flushed {
            match self.poll_flush(cx)? {
                Poll::Ready(()) => {}
                Poll::Pending => return Poll::Pending,
            }
        }

        Poll::Ready(Ok(()))
    }

    fn start_send(self: Pin<&mut Self>, item: UdpPacket) -> Result<(), Self::Error> {
        let pin = self.get_mut();
        pin.pending_dns = None;
        pin.pkt = Some(item);
        pin.flushed = false;
        pin.resolved_dst = None;
        Ok(())
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        if self.flushed {
            return Poll::Ready(Ok(()));
        }

        let Self {
            ref mut inner,
            ref mut is_ipv6,
            ref mut pkt,
            ref resolver,
            ref mut ip_to_logical,
            ref mut last_logical_prune,
            ref mut domain_to_ip,
            ref mut domain_cache_epoch,
            ref mut pending_dns,
            ref mut resolved_dst,
            ..
        } = *self;

        let sock_is_ipv6 = match *is_ipv6 {
            Some(v) => v,
            None => {
                let v = inner.local_addr()?.is_ipv6();
                *is_ipv6 = Some(v);
                v
            }
        };

        let p = pkt
            .as_ref()
            .ok_or_else(|| io::Error::other("no packet to send"))?;

        let dst = match &p.dst_addr {
            SocksAddr::Ip(addr) => {
                // Explicit IP path: clear any stale DNS state from a prior
                // packet.
                *pending_dns = None;
                *resolved_dst = None;
                *addr
            }
            SocksAddr::Domain(domain, port) => {
                let live_dns_epoch = crate::app::dns::current_dns_cache_epoch();
                if *domain_cache_epoch != live_dns_epoch {
                    domain_to_ip.clear();
                    *domain_cache_epoch = live_dns_epoch;
                }

                if let Some(addr) = *resolved_dst {
                    // Already resolved on a prior poll; skip DNS entirely.
                    addr
                } else if let Some((ip, ts)) = domain_to_ip.get_mut(domain)
                    && ts.elapsed() < UDP_DOMAIN_CACHE_TTL
                {
                    let ip = *ip;
                    let addr = SocketAddr::from((ip, *port));
                    *resolved_dst = Some(addr);
                    addr
                } else {
                    let fut_mutex = pending_dns.get_or_insert_with(|| {
                        let resolver = resolver.clone();
                        let domain = domain.clone();
                        StdMutex::new(Box::pin(async move {
                            let ip = if sock_is_ipv6 {
                                resolver.resolve(&domain, false).await.map_err(
                                    |_| io::Error::other("resolve domain failed"),
                                )?
                            } else {
                                resolver
                                    .resolve_v4(&domain, false)
                                    .await
                                    .map_err(|_| {
                                        io::Error::other("resolve domain failed")
                                    })?
                                    .map(IpAddr::V4)
                            };
                            match ip {
                                Some(ip) => Ok(ip),
                                None => Err(io::Error::other(format!(
                                    "resolve domain failed: {domain}"
                                ))),
                            }
                        }))
                    });
                    let fut = fut_mutex
                        .get_mut()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let dns_result = ready!(fut.as_mut().poll(cx));
                    // Always clear the future once it has completed (regardless
                    // of success or failure) so subsequent retries start fresh.
                    *pending_dns = None;
                    let ip = dns_result?;

                    let now = Instant::now();
                    if domain_to_ip.len() >= UDP_DOMAIN_CACHE_MAX {
                        domain_to_ip.retain(|_, (_, ts)| {
                            now.duration_since(*ts) < UDP_DOMAIN_CACHE_TTL
                        });
                        if domain_to_ip.len() >= UDP_DOMAIN_CACHE_MAX
                            && let Some(oldest) = domain_to_ip
                                .iter()
                                .min_by_key(|(_, (_, ts))| *ts)
                                .map(|(k, _)| k.clone())
                        {
                            domain_to_ip.remove(&oldest);
                        }
                    }
                    domain_to_ip.insert(domain.clone(), (ip, now));

                    let addr = SocketAddr::from((ip, *port));
                    *resolved_dst = Some(addr);
                    addr
                }
            }
        };

        // When sending from a dual-stack AF_INET6 socket, the OS requires IPv4
        // destinations to be expressed as IPv4-mapped IPv6 addresses
        // (::ffff:x.x.x.x). Tokio's poll_send_to does not do this automatically
        // and will return EINVAL otherwise.
        let send_dst = match (sock_is_ipv6, dst) {
            (true, SocketAddr::V4(v4)) => {
                SocketAddr::V6(std::net::SocketAddrV6::new(
                    v4.ip().to_ipv6_mapped(),
                    v4.port(),
                    0,
                    0,
                ))
            }
            _ => dst,
        };

        let n = ready!(inner.poll_send_to(cx, p.data.as_slice(), send_dst))?;

        let sent_pkt = pkt.take().expect("packet present");
        let data_len = sent_pkt.data.len();

        match sent_pkt.dst_addr {
            SocksAddr::Ip(_) => {
                if !ip_to_logical.is_empty() {
                    ip_to_logical.remove(&dst);
                }
            }
            logical @ SocksAddr::Domain(..) => {
                let now = Instant::now();
                if ip_to_logical.len() >= UDP_DOMAIN_CACHE_MAX
                    || now.duration_since(*last_logical_prune) >= UDP_DOMAIN_MAP_TTL
                {
                    ip_to_logical.retain(|_, (_, ts)| {
                        now.duration_since(*ts) < UDP_DOMAIN_MAP_TTL
                    });
                    *last_logical_prune = now;
                }
                match ip_to_logical.get_mut(&dst) {
                    Some((existing, ts)) if *existing == logical => {
                        *ts = now;
                    }
                    _ => {
                        ip_to_logical.insert(dst, (logical, now));
                    }
                }
            }
        }
        self.flushed = true;

        if n == data_len {
            Poll::Ready(Ok(()))
        } else {
            Poll::Ready(Err(new_io_error(format!(
                "failed to send all data, only sent {n} bytes"
            ))))
        }
    }

    fn poll_close(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        ready!(self.poll_flush(cx))?;
        Poll::Ready(Ok(()))
    }
}

impl Stream for OutboundDatagramImpl {
    type Item = UdpPacket;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let Self {
            ref mut inner,
            ref mut recv_buf,
            ref ip_to_logical,
            ..
        } = *self;
        let mut buf = ReadBuf::new(recv_buf.as_mut_slice());
        match ready!(inner.poll_recv_from(cx, &mut buf)) {
            Ok(src) => {
                let data = buf.filled().to_vec();
                // On dual-stack (AF_INET6) sockets the OS returns IPv4
                // sender addresses in IPv4-mapped form (::ffff:x.x.x.x).
                // Canonicalize back to plain IPv4 so that ip_to_logical
                // lookups succeed and the returned src_addr matches what the
                // caller (e.g. a DNS client) expects.
                let src = match src {
                    SocketAddr::V6(v6) => {
                        if let Some(v4) = v6.ip().to_ipv4_mapped() {
                            SocketAddr::from((v4, v6.port()))
                        } else {
                            src
                        }
                    }
                    _ => src,
                };
                let src_addr = ip_to_logical
                    .get(&src)
                    .map(|(logical, _)| logical.clone())
                    .unwrap_or_else(|| src.into());
                Poll::Ready(Some(UdpPacket {
                    data,
                    src_addr,
                    dst_addr: SocksAddr::any_ipv4(),
                    ..Default::default()
                }))
            }
            Err(_) => Poll::Ready(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::dns::MockClashResolver;
    use futures::{SinkExt, StreamExt};
    use std::{collections::HashSet, net::Ipv4Addr, sync::Arc, time::Duration};
    use tokio::net::UdpSocket;

    /// Spawn a loopback UDP echo server; returns its port.
    async fn spawn_echo_server() -> u16 {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let _ = sock.send_to(&buf[..n], peer).await;
            }
        });
        port
    }

    /// Build an `OutboundDatagramImpl` backed by a loopback socket with a mock
    /// resolver that maps every domain to `127.0.0.1`.
    async fn make_datagram() -> OutboundDatagramImpl {
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve_v4()
            .returning(|_, _| Ok(Some(Ipv4Addr::LOCALHOST)));
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        OutboundDatagramImpl::new(udp, Arc::new(resolver))
    }

    #[tokio::test]
    async fn test_single_dest_domain_src_addr_restored() {
        let echo_port = spawn_echo_server().await;
        let mut datagram = make_datagram().await;

        let dst = SocksAddr::Domain("echo.test".to_owned(), echo_port);
        datagram
            .send(UdpPacket {
                data: b"hello".to_vec(),
                dst_addr: dst.clone(),
                ..Default::default()
            })
            .await
            .unwrap();

        let pkt = tokio::time::timeout(Duration::from_secs(2), datagram.next())
            .await
            .expect("timed out")
            .expect("stream ended");

        assert_eq!(pkt.src_addr, dst, "src_addr must be restored to the domain");
        assert_eq!(pkt.data, b"hello");
    }

    /// A single outbound socket sends to **two** different domain destinations
    /// (1→N); each response must carry the correct logical src_addr.
    #[tokio::test]
    async fn test_multi_dest_1_to_n_src_addr_restored() {
        let port_a = spawn_echo_server().await;
        let port_b = spawn_echo_server().await;
        let mut datagram = make_datagram().await;

        let dst_a = SocksAddr::Domain("echo1.test".to_owned(), port_a);
        let dst_b = SocksAddr::Domain("echo2.test".to_owned(), port_b);

        // One socket, two destinations — 1→N.
        datagram
            .send(UdpPacket {
                data: b"to-a".to_vec(),
                dst_addr: dst_a.clone(),
                ..Default::default()
            })
            .await
            .unwrap();
        datagram
            .send(UdpPacket {
                data: b"to-b".to_vec(),
                dst_addr: dst_b.clone(),
                ..Default::default()
            })
            .await
            .unwrap();

        // Responses may arrive in any order.
        let timeout = Duration::from_secs(2);
        let pkt1 = tokio::time::timeout(timeout, datagram.next())
            .await
            .expect("timed out waiting for first response")
            .expect("stream ended");
        let pkt2 = tokio::time::timeout(timeout, datagram.next())
            .await
            .expect("timed out waiting for second response")
            .expect("stream ended");

        let got: HashSet<SocksAddr> =
            [pkt1.src_addr, pkt2.src_addr].into_iter().collect();
        assert!(got.contains(&dst_a), "missing echo1.test src_addr");
        assert!(got.contains(&dst_b), "missing echo2.test src_addr");
    }

    /// When DNS resolution fails, `poll_flush` must return an error and clear
    /// `pending_dns` so that a subsequent `send` can start a fresh DNS query
    /// without panicking with "JoinHandle polled after completion".
    #[tokio::test]
    async fn test_dns_failure_does_not_panic_on_retry() {
        let mut resolver = MockClashResolver::new();
        // First call: resolution fails.
        // Second call (after retry): resolution succeeds.
        let mut call_count = 0u8;
        resolver.expect_resolve_v4().returning(move |_, _| {
            call_count += 1;
            if call_count == 1 {
                Err(anyhow::anyhow!("simulated DNS failure"))
            } else {
                Ok(Some(Ipv4Addr::LOCALHOST))
            }
        });
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut datagram = OutboundDatagramImpl::new(udp, Arc::new(resolver));

        let echo_port = spawn_echo_server().await;
        let dst = SocksAddr::Domain("fail.test".to_owned(), echo_port);

        // First send: DNS fails — must return Err, not panic.
        let result = datagram
            .send(UdpPacket {
                data: b"hello".to_vec(),
                dst_addr: dst.clone(),
                ..Default::default()
            })
            .await;
        assert!(result.is_err(), "expected error on DNS failure");

        // Second send (same destination): DNS succeeds — must NOT panic.
        datagram
            .send(UdpPacket {
                data: b"hello again".to_vec(),
                dst_addr: dst.clone(),
                ..Default::default()
            })
            .await
            .expect("second send must succeed after DNS recovers");
    }
    /// inbound packets to the outbound socket and they are forwarded.
    /// The src_addr of an unsolicited packet falls back to the raw IP.
    #[tokio::test]
    async fn test_full_cone_unsolicited_inbound_accepted() {
        let echo_port = spawn_echo_server().await;
        let mut datagram = make_datagram().await;

        // Read the outbound port before moving `datagram` into the stream.
        let outbound_port = {
            let addr = datagram
                .inner
                .local_addr()
                .expect("local_addr must be available");
            addr.port()
        };

        // Establish a session to the echo server so ip_to_logical is populated.
        let dst = SocksAddr::Domain("echo.test".to_owned(), echo_port);
        datagram
            .send(UdpPacket {
                data: b"establish".to_vec(),
                dst_addr: dst.clone(),
                ..Default::default()
            })
            .await
            .unwrap();

        let pkt = tokio::time::timeout(Duration::from_secs(2), datagram.next())
            .await
            .expect("timed out")
            .expect("stream ended");
        assert_eq!(
            pkt.src_addr, dst,
            "echo response must restore domain src_addr"
        );

        // A third-party socket (absent from ip_to_logical) sends unsolicited.
        let third_party = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let third_party_addr = third_party.local_addr().unwrap();
        third_party
            .send_to(b"unsolicited", ("127.0.0.1", outbound_port))
            .await
            .unwrap();

        let pkt = tokio::time::timeout(Duration::from_secs(2), datagram.next())
            .await
            .expect("timed out waiting for unsolicited packet")
            .expect("stream ended");

        // Full-cone: the packet is delivered (not dropped).
        assert_eq!(pkt.data, b"unsolicited");
        // src_addr is the raw IP because the sender is not in ip_to_logical.
        assert_eq!(pkt.src_addr, SocksAddr::Ip(third_party_addr));
    }

    #[tokio::test]
    #[serial_test::serial(dns_cache_epoch)]
    async fn test_repeated_packets_to_same_domain_resolve_once() {
        let echo_port = spawn_echo_server().await;
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve_v4()
            .times(1)
            .returning(|_, _| Ok(Some(Ipv4Addr::LOCALHOST)));
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut datagram = OutboundDatagramImpl::new(udp, Arc::new(resolver));

        let dst = SocksAddr::Domain("cached.test".to_owned(), echo_port);
        for i in 0..16u8 {
            datagram
                .send(UdpPacket {
                    data: vec![i],
                    dst_addr: dst.clone(),
                    ..Default::default()
                })
                .await
                .unwrap();
            let pkt = tokio::time::timeout(Duration::from_secs(2), datagram.next())
                .await
                .expect("timed out")
                .expect("stream ended");
            assert_eq!(pkt.src_addr, dst);
            assert_eq!(pkt.data, vec![i]);
        }
    }

    #[tokio::test]
    #[serial_test::serial(dns_cache_epoch)]
    async fn test_dns_cache_epoch_bump_invalidates_domain_cache() {
        let echo_port = spawn_echo_server().await;
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve_v4()
            .times(2)
            .returning(|_, _| Ok(Some(Ipv4Addr::LOCALHOST)));
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut datagram = OutboundDatagramImpl::new(udp, Arc::new(resolver));

        let dst = SocksAddr::Domain("flushed.test".to_owned(), echo_port);
        datagram
            .send(UdpPacket {
                data: vec![1],
                dst_addr: dst.clone(),
                ..Default::default()
            })
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), datagram.next())
            .await
            .unwrap()
            .unwrap();

        // Simulate memory-pressure / Fake-IP DNS cache flush.
        crate::app::dns::bump_dns_cache_epoch();

        // Next send must re-resolve immediately rather than serving stale IP.
        datagram
            .send(UdpPacket {
                data: vec![2],
                dst_addr: dst.clone(),
                ..Default::default()
            })
            .await
            .unwrap();
        let pkt = tokio::time::timeout(Duration::from_secs(2), datagram.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pkt.data, vec![2]);
    }
}
