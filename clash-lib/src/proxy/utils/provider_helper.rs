use crate::{
    app::remote_content_manager::providers::proxy_provider::ArcProxyProvider,
    proxy::AnyOutboundHandler,
};
use std::{collections::HashSet, sync::Arc};

/// Return a shared slice of deduplicated proxies across `providers`.
///
/// For the common single-provider case (inline group `proxies` or single `use`
/// provider), this is an `O(1)` `Arc::clone` with zero heap allocations.
pub async fn get_proxies_from_providers_arc(
    providers: &[ArcProxyProvider],
    touch: bool,
) -> Arc<[AnyOutboundHandler]> {
    match providers {
        [] => [].into(),
        [single] => {
            if touch {
                single.touch().await;
            }
            single.proxies_arc().await
        }
        many => {
            let mut snapshots = Vec::with_capacity(many.len());
            let mut total_cap = 0usize;
            for provider in many {
                if touch {
                    provider.touch().await;
                }
                let snap = provider.proxies_arc().await;
                total_cap += snap.len();
                snapshots.push(snap);
            }

            let mut seen: HashSet<&str> = HashSet::with_capacity(total_cap);
            let mut proxies = Vec::with_capacity(total_cap);
            for snap in &snapshots {
                for proxy in snap.iter() {
                    if seen.insert(proxy.name()) {
                        proxies.push(proxy.clone());
                    }
                }
            }
            proxies.into()
        }
    }
}

pub async fn get_proxies_from_providers(
    providers: &[ArcProxyProvider],
    touch: bool,
) -> Vec<AnyOutboundHandler> {
    get_proxies_from_providers_arc(providers, touch)
        .await
        .to_vec()
}
