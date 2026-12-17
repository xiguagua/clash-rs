mod helpers;

use async_trait::async_trait;

use self::helpers::{
    StrategyFn, strategy_consistent_hashring, strategy_rr, strategy_sticky_session,
};
use crate::{
    app::remote_content_manager::ProxyHealth,
    config::internal::proxy::LoadBalanceStrategy,
    proxy::{
        AnyOutboundHandler, OutboundType,
        group::{Group, GroupProxyAPIResponse, SelectingGroup},
    },
    session::Session,
};

pub struct Handler {
    group: Group,

    /// Keeps its own state, so concurrent connections don't serialize on a
    /// lock while a strategy waits on proxy liveness.
    strategy_fn: StrategyFn,
}

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadBalance")
            .field("name", &self.group.name)
            .finish()
    }
}

impl Handler {
    pub fn new(
        group: Group,
        strategy: LoadBalanceStrategy,
        proxy_health: ProxyHealth,
    ) -> Self {
        let strategy_fn = match strategy {
            LoadBalanceStrategy::ConsistentHashing => {
                strategy_consistent_hashring(proxy_health)
            }
            LoadBalanceStrategy::RoundRobin => strategy_rr(proxy_health),
            LoadBalanceStrategy::StickySession => {
                strategy_sticky_session(proxy_health)
            }
        };

        Self { group, strategy_fn }
    }
}

impl SelectingGroup for Handler {
    const PROTO: OutboundType = OutboundType::LoadBalance;

    async fn pick(&self, sess: &Session, _udp: bool) -> Option<AnyOutboundHandler> {
        let proxies = self.group.proxies(true).await;
        (self.strategy_fn)(proxies, sess).await
    }

    async fn carries_udp(&self) -> bool {
        for proxy in self.group.proxies(false).await {
            if proxy.support_udp().await {
                return true;
            }
        }
        false
    }
}

#[async_trait]
impl GroupProxyAPIResponse for Handler {
    fn group(&self) -> &Group {
        &self.group
    }

    async fn get_active_proxy(&self) -> Option<AnyOutboundHandler> {
        None
    }
}
