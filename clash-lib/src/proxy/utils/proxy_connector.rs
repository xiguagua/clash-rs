use crate::common::socket_mark::SocketMark;
use async_trait::async_trait;
use futures::{FutureExt, future::BoxFuture};
use std::{
    collections::HashMap,
    fmt::Debug,
    net::SocketAddr,
    sync::{Arc, LazyLock, Weak},
    time::Duration,
};
use tokio::sync::RwLock;
use tracing::trace;

use super::{new_tcp_stream_happy_eyeballs, new_udp_socket};
use crate::{
    app::{
        dns::{ThreadSafeDNSResolver, proxy_server_resolver},
        net::OutboundInterface,
    },
    common::errors::new_io_error,
    config::internal::proxy::PROXY_GLOBAL,
    proxy::{
        AnyOutboundHandler, Connected, ConnectedDatagram, ConnectedStream,
        datagram::PacketDatagram, direct::datagram::DirectUdpIo,
    },
    session::{Network, Session, SocksAddr, Type},
};

/// allows a proxy to get a connection to a remote server
#[async_trait]
pub trait RemoteConnector: Send + Sync + Debug {
    async fn connect_stream(
        &self,
        resolver: ThreadSafeDNSResolver,
        address: &str,
        port: u16,
        iface: Option<&OutboundInterface>,
        packet_mark: Option<SocketMark>,
    ) -> std::io::Result<ConnectedStream>;

    async fn connect_datagram(
        &self,
        resolver: ThreadSafeDNSResolver,
        destination: SocksAddr,
        iface: Option<&OutboundInterface>,
        packet_mark: Option<SocketMark>,
    ) -> std::io::Result<ConnectedDatagram>;
}

#[derive(Debug)]
pub struct DirectConnector;

impl DirectConnector {
    pub fn new() -> Self {
        Self
    }
}

pub static GLOBAL_DIRECT_CONNECTOR: LazyLock<Arc<dyn RemoteConnector>> =
    LazyLock::new(global_direct_connector);

fn global_direct_connector() -> Arc<dyn RemoteConnector> {
    Arc::new(DirectConnector::new())
}

#[async_trait]
impl RemoteConnector for DirectConnector {
    async fn connect_stream(
        &self,
        resolver: ThreadSafeDNSResolver,
        address: &str,
        port: u16,
        iface: Option<&OutboundInterface>,
        so_mark: Option<SocketMark>,
    ) -> std::io::Result<ConnectedStream> {
        let addrs: Vec<SocketAddr> = if let Some(ip) =
            crate::app::dns::parse_ip_literal(address)
        {
            vec![SocketAddr::new(ip, port)]
        } else {
            let resolver = proxy_server_resolver(&resolver);
            let ips = resolver
                .resolve_all(address, false)
                .await
                .map_err(|v| new_io_error(format!("can't resolve dns: {v}")))?;
            if ips.is_empty() {
                let ip = resolver
                    .resolve(address, false)
                    .await
                    .map_err(|v| new_io_error(format!("can't resolve dns: {v}")))?
                    .ok_or(new_io_error("no dns result"))?;
                vec![SocketAddr::new(ip, port)]
            } else {
                ips.into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect()
            }
        };

        new_tcp_stream_happy_eyeballs(&addrs, iface, so_mark)
            .await
            .map(|x| Connected::direct(Box::new(x) as _))
    }

    async fn connect_datagram(
        &self,
        resolver: ThreadSafeDNSResolver,
        destination: SocksAddr,
        iface: Option<&OutboundInterface>,
        so_mark: Option<SocketMark>,
    ) -> std::io::Result<ConnectedDatagram> {
        let dgram = new_udp_socket(
            None,
            iface,
            so_mark,
            destination
                .ip()
                .map(|ip| SocketAddr::new(ip, destination.port())),
        )
        .await
        .map(|x| {
            PacketDatagram::new(DirectUdpIo::new(
                x,
                proxy_server_resolver(&resolver),
            ))
        })?;

        Ok(Connected::direct(Box::new(dgram)))
    }
}

/// The session in which one proxy reaches the server of the next.
///
/// An IP literal has to arrive as `SocksAddr::Ip`, so that the proxy sends
/// ATYP=IPv4/IPv6 instead of a domain. `SocksAddr::try_from` does that.
fn hop_session(
    network: Network,
    destination: SocksAddr,
    iface: Option<&OutboundInterface>,
    so_mark: Option<SocketMark>,
) -> Session {
    Session {
        network,
        typ: Type::Ignore,
        destination,
        iface: iface.cloned(),
        so_mark,
        ..Default::default()
    }
}

pub struct ProxyConnector {
    proxy: AnyOutboundHandler,
    /// `None` connects as the proxy does on its own, with its own dialer.
    connector: Option<Box<dyn RemoteConnector>>,
    /// The destination that the relay carries. The other addresses it dials
    /// are the servers of its proxies.
    destination: SocksAddr,
}

impl ProxyConnector {
    pub fn new(
        proxy: AnyOutboundHandler,
        connector: Option<Box<dyn RemoteConnector>>,
        relayed: &Session,
    ) -> Self {
        Self {
            proxy,
            connector,
            destination: relayed.destination.clone(),
        }
    }

    /// The resolver for a hop to `destination`.
    fn resolver(
        &self,
        resolver: ThreadSafeDNSResolver,
        destination: &SocksAddr,
    ) -> ThreadSafeDNSResolver {
        if *destination == self.destination {
            resolver
        } else {
            proxy_server_resolver(&resolver)
        }
    }
}

impl Debug for ProxyConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyConnector")
            .field("proxy", &self.proxy.name())
            .finish()
    }
}

#[async_trait]
impl RemoteConnector for ProxyConnector {
    async fn connect_stream(
        &self,
        resolver: ThreadSafeDNSResolver,
        address: &str,
        port: u16,
        iface: Option<&OutboundInterface>,
        so_mark: Option<SocketMark>,
    ) -> std::io::Result<ConnectedStream> {
        let destination = SocksAddr::try_from((address.to_owned(), port))?;
        let resolver = self.resolver(resolver, &destination);
        let sess = hop_session(Network::Tcp, destination, iface, so_mark);

        trace!(
            "proxy connector `{}` connecting to {}:{}",
            self.proxy.name(),
            address,
            port
        );

        match &self.connector {
            Some(connector) => {
                self.proxy
                    .connect_stream_with_connector(
                        &sess,
                        resolver,
                        connector.as_ref(),
                    )
                    .await
            }
            None => self.proxy.connect_stream(&sess, resolver).await,
        }
    }

    async fn connect_datagram(
        &self,
        resolver: ThreadSafeDNSResolver,
        destination: SocksAddr,
        iface: Option<&OutboundInterface>,
        so_mark: Option<SocketMark>,
    ) -> std::io::Result<ConnectedDatagram> {
        let resolver = self.resolver(resolver, &destination);
        let sess = hop_session(Network::Udp, destination, iface, so_mark);
        match &self.connector {
            Some(connector) => {
                self.proxy
                    .connect_datagram_with_connector(
                        &sess,
                        resolver,
                        connector.as_ref(),
                    )
                    .await
            }
            None => self.proxy.connect_datagram(&sess, resolver).await,
        }
    }
}

tokio::task_local! {
    /// The outbounds that wait for their dialer.
    static DIALLING: Vec<String>;
}

/// Connects through the outbound `name`, with that outbound's own dialer.
///
/// It is looked up for each connection, because providers replace their
/// proxies. Without it, nothing is dialled.
pub struct DialerConnector {
    name: String,
    /// The proxy that dials through `name`.
    owner: String,
    /// Weak: the registry owns the handlers that own this connector.
    registry: Weak<RwLock<HashMap<String, AnyOutboundHandler>>>,
    /// The proxies of the provider that the dialling proxy is from.
    siblings: Weak<RwLock<Vec<AnyOutboundHandler>>>,
}

impl DialerConnector {
    /// Makes `handler` use its `dialer-proxy`, if it has one.
    pub async fn register(
        handler: &AnyOutboundHandler,
        registry: Weak<RwLock<HashMap<String, AnyOutboundHandler>>>,
        siblings: Weak<RwLock<Vec<AnyOutboundHandler>>>,
    ) {
        if let Some(name) = handler.support_dialer() {
            handler
                .register_connector(Arc::new(Self {
                    name: name.to_owned(),
                    owner: handler.name().to_owned(),
                    registry,
                    siblings,
                }))
                .await;
        }
    }

    async fn find(&self) -> Option<AnyOutboundHandler> {
        let named = |proxies: &[AnyOutboundHandler]| -> Option<AnyOutboundHandler> {
            proxies.iter().find(|p| p.name() == self.name).cloned()
        };
        for _ in 0..50 {
            let (found, global) = {
                let registry = self.registry.upgrade()?;
                let registry = registry.read().await;
                (
                    registry.get(&self.name).cloned(),
                    registry.get(PROXY_GLOBAL).cloned(),
                )
            };
            if found.is_some() {
                return found;
            }
            if let Some(siblings) = self.siblings.upgrade()
                && let Some(found) = named(&siblings.read().await)
            {
                return Some(found);
            }
            // GLOBAL has the proxies of every provider. Until it is there,
            // the config is still loading.
            if let Some(global) = global {
                return named(&global.try_as_group_handler()?.get_proxies().await);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        None
    }

    async fn dial<'a, T>(
        &self,
        connect: impl FnOnce(AnyOutboundHandler) -> BoxFuture<'a, std::io::Result<T>>,
    ) -> std::io::Result<T> {
        let mut dialling = DIALLING.try_with(Vec::clone).unwrap_or_default();
        let mut looped = dialling.contains(&self.owner);
        dialling.push(self.owner.clone());

        let proxy = self.find().await.ok_or_else(|| {
            new_io_error(format!("dialer-proxy {} not found", self.name))
        })?;
        // Checked before connecting: a proxy may hold a lock while it dials.
        let mut next = Some(proxy.clone());
        while let Some(active) = next {
            looped |= dialling.iter().any(|name| name == active.name());
            next = match active.try_as_group_handler() {
                Some(group) => group.get_active_proxy().await,
                None => None,
            };
        }
        if looped {
            return Err(new_io_error(format!(
                "dialer-proxy {} of {} is part of a loop",
                self.name, self.owner
            )));
        }
        DIALLING.scope(dialling, connect(proxy)).await
    }
}

impl Debug for DialerConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DialerConnector({})", self.name)
    }
}

#[async_trait]
impl RemoteConnector for DialerConnector {
    async fn connect_stream(
        &self,
        resolver: ThreadSafeDNSResolver,
        address: &str,
        port: u16,
        iface: Option<&OutboundInterface>,
        so_mark: Option<SocketMark>,
    ) -> std::io::Result<ConnectedStream> {
        let destination = SocksAddr::try_from((address.to_owned(), port))?;
        let resolver = proxy_server_resolver(&resolver);
        let sess = hop_session(Network::Tcp, destination, iface, so_mark);
        self.dial(|proxy| {
            async move { proxy.connect_stream(&sess, resolver).await }.boxed()
        })
        .await
    }

    async fn connect_datagram(
        &self,
        resolver: ThreadSafeDNSResolver,
        destination: SocksAddr,
        iface: Option<&OutboundInterface>,
        so_mark: Option<SocketMark>,
    ) -> std::io::Result<ConnectedDatagram> {
        let resolver = proxy_server_resolver(&resolver);
        let sess = hop_session(Network::Udp, destination, iface, so_mark);
        self.dial(|proxy| {
            async move { proxy.connect_datagram(&sess, resolver).await }.boxed()
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        app::dns::MockClashResolver, config::internal::proxy::PROXY_DIRECT,
        proxy::direct,
    };

    #[tokio::test]
    async fn only_proxy_servers_use_their_own_resolver() -> anyhow::Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let relay = |destination: &str| {
            let sess = Session {
                destination: (destination.to_owned(), addr.port()).try_into()?,
                ..Default::default()
            };
            let direct = Arc::new(direct::Handler::new(PROXY_DIRECT));
            anyhow::Ok(ProxyConnector::new(direct, None, &sess))
        };
        for (connector, to_server) in [
            (&DirectConnector as &dyn RemoteConnector, true),
            (&relay("user.test")?, true),
            (&relay("node.test")?, false),
        ] {
            let resolver = move |answers: bool| {
                let mut resolver = MockClashResolver::new();
                resolver.expect_resolve_all().returning(move |_, _| {
                    anyhow::ensure!(answers, "the wrong resolver");
                    Ok(vec![addr.ip()])
                });
                resolver
            };
            let mut normal = resolver(!to_server);
            normal
                .expect_proxy_server_resolver()
                .returning(move || Some(Arc::new(resolver(to_server))));
            connector
                .connect_stream(
                    Arc::new(normal),
                    "node.test",
                    addr.port(),
                    None,
                    None,
                )
                .await?;
        }
        Ok(())
    }
}
