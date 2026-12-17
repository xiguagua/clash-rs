use crate::{
    app::{
        dns::ThreadSafeDNSResolver,
        remote_content_manager::providers::proxy_provider::ArcProxyProvider,
    },
    proxy::{
        AnyOutboundHandler, ConnectedDatagram, ConnectedStream, ConnectorType,
        DialWithConnector, OutboundHandler, OutboundType,
        utils::{RemoteConnector, provider_helper::get_proxies_from_providers},
    },
    session::Session,
};
use async_trait::async_trait;
use erased_serde::Serialize;
use std::{collections::HashMap, future::Future, io};
use tracing::debug;

pub mod fallback;
pub mod loadbalance;
pub mod relay;
pub mod selector;
pub mod smart;
pub mod urltest;

/// What all groups have in common.
#[derive(Default)]
pub struct Group {
    pub name: String,
    pub icon: Option<String>,
    pub test_url: Option<String>,
    pub providers: Vec<ArcProxyProvider>,
}

impl Group {
    /// The proxies of all its providers. `touch` marks the providers as used.
    async fn proxies(&self, touch: bool) -> Vec<AnyOutboundHandler> {
        get_proxies_from_providers(&self.providers, touch).await
    }
}

/// A group that sends each session through one of its proxies. Implementing
/// this makes it an [`OutboundHandler`].
pub trait SelectingGroup: GroupProxyAPIResponse {
    const PROTO: OutboundType;
    /// Whether it can send datagrams through the hops before it in a relay.
    /// Only for groups with an active proxy, whose connector support they
    /// then have.
    const RELAYS_UDP: bool = false;

    /// The proxy for a new session. A group with its own `open_stream` is only
    /// asked for datagrams, and for streams through another hop.
    fn pick(
        &self,
        sess: &Session,
        udp: bool,
    ) -> impl Future<Output = Option<AnyOutboundHandler>> + Send;

    fn carries_udp(&self) -> impl Future<Output = bool> + Send {
        async {
            match self.get_active_proxy().await {
                Some(proxy) => proxy.support_udp().await,
                None => false,
            }
        }
    }

    /// Called with the result of connecting through a picked proxy.
    fn report(
        &self,
        _proxy: &str,
        _sess: &Session,
        _connected: bool,
    ) -> impl Future<Output = ()> + Send {
        async {}
    }

    fn open_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> impl Future<Output = io::Result<ConnectedStream>> + Send {
        async move {
            let proxy = picked(self, sess, false).await?;
            let res = proxy.connect_stream(sess, resolver).await;
            self.report(proxy.name(), sess, res.is_ok()).await;
            res
        }
    }
}

async fn picked<G: SelectingGroup + ?Sized>(
    group: &G,
    sess: &Session,
    udp: bool,
) -> io::Result<AnyOutboundHandler> {
    let name = group.name();
    let proxy = group
        .pick(sess, udp)
        .await
        .ok_or_else(|| io::Error::other(format!("no proxy found for {name}")))?;
    debug!("{name} use proxy {}", proxy.name());
    Ok(proxy)
}

impl<G: SelectingGroup> DialWithConnector for G {}

#[async_trait]
impl<G: SelectingGroup> OutboundHandler for G {
    fn name(&self) -> &str {
        &self.group().name
    }

    fn proto(&self) -> OutboundType {
        G::PROTO
    }

    async fn support_udp(&self) -> bool {
        self.carries_udp().await
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<ConnectedStream> {
        let stream = self.open_stream(sess, resolver).await?;
        Ok(stream.through(self.name()))
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<ConnectedDatagram> {
        let proxy = picked(self, sess, true).await?;
        let res = proxy.connect_datagram(sess, resolver).await;
        self.report(proxy.name(), sess, res.is_ok()).await;
        Ok(res?.through(self.name()))
    }

    async fn support_connector(&self) -> ConnectorType {
        if !G::RELAYS_UDP {
            return ConnectorType::Tcp;
        }
        match self.get_active_proxy().await {
            Some(proxy) => proxy.support_connector().await,
            None => ConnectorType::None,
        }
    }

    async fn connect_stream_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<ConnectedStream> {
        let proxy = picked(self, sess, false).await?;
        let res = proxy
            .connect_stream_with_connector(sess, resolver, connector)
            .await;
        self.report(proxy.name(), sess, res.is_ok()).await;
        Ok(res?.through_hop(self.name()))
    }

    async fn connect_datagram_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<ConnectedDatagram> {
        if !G::RELAYS_UDP {
            return Err(io::Error::other(format!(
                "udp relay not supported for {}",
                self.proto()
            )));
        }
        let proxy = picked(self, sess, true).await?;
        let res = proxy
            .connect_datagram_with_connector(sess, resolver, connector)
            .await;
        self.report(proxy.name(), sess, res.is_ok()).await;
        Ok(res?.through_hop(self.name()))
    }

    fn try_as_group_handler(&self) -> Option<&dyn GroupProxyAPIResponse> {
        Some(self)
    }
}

/// Convenience trait for group proxy serializing API responses.
#[async_trait]
pub trait GroupProxyAPIResponse: OutboundHandler {
    fn group(&self) -> &Group;

    /// Returns all proxies in the group, which are usually stored in a list of
    /// ProxyProviders.
    async fn get_proxies(&self) -> Vec<AnyOutboundHandler> {
        self.group().proxies(false).await
    }

    /// Returns the current effective proxy for the group.
    /// e.g. for a selector, it returns the currently selected proxy, and for
    /// urltest, it returns the fastest proxy, etc.
    async fn get_active_proxy(&self) -> Option<AnyOutboundHandler>;

    /// used in the API responses.
    async fn as_map(&self) -> HashMap<String, Box<dyn Serialize + Send>> {
        let all = self.get_proxies().await;

        let mut m = HashMap::new();

        if let Some(active) = self.get_active_proxy().await {
            m.insert("now".to_string(), Box::new(active.name().to_owned()) as _);
        }

        m.insert(
            "icon".to_string(),
            Box::new(self.group().icon.clone().unwrap_or_default()) as _,
        );
        m.insert("hidden".to_string(), Box::new(false) as _);
        m.insert(
            "testUrl".to_string(),
            Box::new(self.group().test_url.clone().unwrap_or_default()) as _,
        );

        m.insert(
            "all".to_string(),
            Box::new(all.iter().map(|x| x.name().to_owned()).collect::<Vec<_>>())
                as _,
        );
        m
    }

    /// Switches to the node with the lowest delay after a manual test, ignoring
    /// the tolerance. Only url-test groups do anything here.
    fn force_fastest(&self) {}
}
