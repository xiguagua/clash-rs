use std::{
    net::{IpAddr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use futures::{SinkExt, StreamExt};
use rand::seq::IndexedRandom;
use tokio::sync::mpsc::Sender;
use tracing::{debug, trace, warn};

use super::{Socket, new_udp_socket};
use crate::{
    app::dns::ThreadSafeDNSResolver,
    proxy::datagram::{ChannelDatagram, UdpPacket},
    session::SocksAddr,
};

/// Resolves UDP destinations outside the poll loop: a lookup over the tunnel
/// needs that loop to run.
#[derive(Clone)]
pub(super) struct UdpDns {
    pub(super) addr_v6: Option<Ipv6Addr>,
    pub(super) dns_servers: Vec<SocketAddr>,
    pub(super) socket_notifier: Sender<Socket>,
}

impl UdpDns {
    async fn new_udp_socket(&self) -> ChannelDatagram {
        new_udp_socket(&self.socket_notifier, None).await
    }

    pub(super) async fn resolve(
        &self,
        domain: &str,
        resolver: Option<&ThreadSafeDNSResolver>,
    ) -> Option<IpAddr> {
        if let Ok(ip) = domain.parse::<IpAddr>() {
            return Some(ip);
        }
        let dns_server = self.dns_servers.choose(&mut rand::rng());
        if let Some(dns_server) = dns_server {
            let ip = self.look_up_dns(domain, *dns_server).await;
            if let Some(ip) = ip {
                debug!("host {} resolved to {} on wg stack", domain, ip);
            }
            ip
        } else {
            match resolver?.resolve(domain, false).await {
                Ok(Some(ip)) => {
                    debug!("host {} resolved to {} on local", domain, ip);
                    Some(ip)
                }
                _ => None,
            }
        }
    }

    pub(super) async fn look_up_dns(
        &self,
        host: &str,
        server: SocketAddr,
    ) -> Option<IpAddr> {
        debug!("looking up {} on {}", host, server);

        async fn query(
            rtype: hickory_proto::rr::RecordType,
            host: &str,
            server: SocketAddr,
            mut socket: ChannelDatagram,
        ) -> Option<IpAddr> {
            let mut host = host.to_string();
            'outer: loop {
                let mut msg = hickory_proto::op::Message::query();

                // `host` comes from the session destination (and from CNAME
                // targets below), so an invalid name must fail the lookup
                // rather than abort the process.
                let name = hickory_proto::rr::Name::from_str_relaxed(&host)
                    .ok()?
                    .append_domain(&hickory_proto::rr::Name::root())
                    .ok()?;
                msg.add_query({
                    let mut q = hickory_proto::op::Query::new();
                    q.set_name(name);
                    q.set_query_type(rtype);
                    q
                });

                msg.metadata.recursion_desired = true;
                msg.metadata.id = rand::random();
                let id = msg.metadata.id;

                let pkt = UdpPacket::new(
                    msg.to_vec().ok()?,
                    SocksAddr::any_ipv4(),
                    server.into(),
                );

                socket.feed(pkt).await.ok()?;
                socket.flush().await.ok()?;
                trace!("sent dns query: {:?}", msg);

                // Only the queried server's answer to this query counts.
                let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                let msg = loop {
                    let pkt = match tokio::time::timeout_at(deadline, socket.next())
                        .await
                    {
                        Ok(Some(pkt)) => pkt,
                        _ => {
                            warn!("wg dns query timed out with server {server}");
                            return None;
                        }
                    };
                    if pkt.src_addr != SocksAddr::Ip(server) {
                        continue;
                    }
                    match hickory_proto::op::Message::from_vec(&pkt.data) {
                        Ok(msg) if msg.metadata.id == id => break msg,
                        _ => continue,
                    }
                };
                trace!("got dns response: {:?}", msg);
                for ans in msg.answers.iter() {
                    if ans.record_type() == rtype {
                        match (rtype, &ans.data) {
                            (_, hickory_proto::rr::RData::CNAME(cname)) => {
                                debug!(
                                    "{} resolved to CNAME {}, asking recursively",
                                    host, cname.0
                                );
                                host = cname.0.to_ascii();
                                continue 'outer;
                            }
                            (
                                hickory_proto::rr::RecordType::A,
                                hickory_proto::rr::RData::A(addr),
                            ) => {
                                return Some(std::net::IpAddr::V4(addr.0));
                            }
                            (
                                hickory_proto::rr::RecordType::AAAA,
                                hickory_proto::rr::RData::AAAA(addr),
                            ) => {
                                return Some(std::net::IpAddr::V6(addr.0));
                            }
                            _ => return None,
                        }
                    }
                }
                return None;
            }
        }

        let socket = self.new_udp_socket().await;
        let v4_query = query(hickory_proto::rr::RecordType::A, host, server, socket);
        if self.addr_v6.is_some() {
            let socket = self.new_udp_socket().await;
            let v6_query =
                query(hickory_proto::rr::RecordType::AAAA, host, server, socket);
            match tokio::time::timeout(
                Duration::from_secs(5),
                futures::future::join(v4_query, v6_query),
            )
            .await
            {
                Ok((_, Some(v6))) => Some(v6),
                Ok((v4, _)) => v4,
                _ => {
                    warn!("wg dns query timed out with server {server}");
                    None
                }
            }
        } else {
            tokio::time::timeout(Duration::from_secs(5), v4_query)
                .await
                .ok()?
        }
    }
}
