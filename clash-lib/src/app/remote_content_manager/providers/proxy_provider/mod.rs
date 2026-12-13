pub mod plain_provider;

pub mod proxy_set_provider;

pub use plain_provider::PlainProvider;
pub use proxy_set_provider::ProxySetProvider;

use std::{collections::HashSet, sync::Arc};

use async_trait::async_trait;

use crate::{
    app::remote_content_manager::providers::Provider, proxy::AnyOutboundHandler,
};

pub type ArcProxyProvider = Arc<dyn ProxyProvider + Send + Sync>;

/// Deduplicate outbound handlers by name while preserving first-seen order.
pub(crate) fn dedup_proxies(
    proxies: Vec<AnyOutboundHandler>,
) -> Arc<[AnyOutboundHandler]> {
    let mut seen = HashSet::with_capacity(proxies.len());
    let mut out = Vec::with_capacity(proxies.len());
    for proxy in proxies {
        if seen.insert(proxy.name().to_owned()) {
            out.push(proxy);
        }
    }
    out.into()
}

#[async_trait]
pub trait ProxyProvider: Provider {
    async fn proxies(&self) -> Vec<AnyOutboundHandler>;
    /// Return a shared, deduplicated slice of proxies without allocating a new
    /// `Vec` or bumping every handler's `Arc` refcount on the hot path.
    async fn proxies_arc(&self) -> Arc<[AnyOutboundHandler]> {
        dedup_proxies(self.proxies().await)
    }
    async fn touch(&self);
    /// this is a blocking call, you may want to spawn a new task to run this
    async fn healthcheck(&self);
    fn healthcheck_url(&self) -> Option<&str> {
        None
    }
}
