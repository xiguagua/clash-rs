use async_trait::async_trait;
use std::fmt::Debug;

use crate::{
    app::remote_content_manager::ProxyHealth,
    proxy::{
        AnyOutboundHandler, OutboundType,
        group::{Group, GroupProxyAPIResponse, SelectingGroup},
    },
    session::Session,
};

pub struct Handler {
    group: Group,
    proxy_health: ProxyHealth,
}

impl Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fallback")
            .field("name", &self.group.name)
            .finish()
    }
}

impl Handler {
    pub fn new(group: Group, proxy_health: ProxyHealth) -> Self {
        Self {
            group,
            proxy_health,
        }
    }

    async fn find_alive_proxy(&self, touch: bool) -> Option<AnyOutboundHandler> {
        let proxies = self.group.proxies(touch).await;
        for proxy in proxies.iter() {
            if self.proxy_health.alive(proxy).await {
                return Some(proxy.clone());
            }
        }
        proxies.first().cloned()
    }
}

impl SelectingGroup for Handler {
    const PROTO: OutboundType = OutboundType::Fallback;

    async fn pick(&self, _: &Session, _udp: bool) -> Option<AnyOutboundHandler> {
        self.find_alive_proxy(true).await
    }
}

#[async_trait]
impl GroupProxyAPIResponse for Handler {
    fn group(&self) -> &Group {
        &self.group
    }

    async fn get_active_proxy(&self) -> Option<AnyOutboundHandler> {
        self.find_alive_proxy(false).await
    }
}
