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

/// Whether a provider has no proxies, e.g. because its first load failed.
pub async fn any_provider_empty(providers: &[ArcProxyProvider]) -> bool {
    for provider in providers {
        if provider.proxies().await.is_empty() {
            return true;
        }
    }
    false
}

pub async fn get_proxies_from_providers(
    providers: &[ArcProxyProvider],
    touch: bool,
) -> Vec<AnyOutboundHandler> {
    get_proxies_from_providers_arc(providers, touch)
        .await
        .to_vec()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::get_proxies_from_providers;
    use crate::{
        app::remote_content_manager::{
            ProxyHealth,
            healthcheck::HealthCheck,
            providers::proxy_provider::{ArcProxyProvider, PlainProvider},
        },
        proxy::{
            AnyOutboundHandler,
            utils::test_utils::noop::{NoopOutboundHandler, NoopResolver},
        },
    };

    #[tokio::test]
    async fn first_proxy_of_each_name_wins_in_order() {
        let proxy = |name: &str| -> AnyOutboundHandler {
            Arc::new(NoopOutboundHandler { name: name.into() })
        };
        let provider = |name: &str, proxies| -> ArcProxyProvider {
            let hc = HealthCheck::new(
                vec![],
                "http://example.com".into(),
                0,
                false,
                ProxyHealth::for_test(Arc::new(NoopResolver)),
            );
            Arc::new(PlainProvider::new(name.into(), proxies, hc).unwrap())
        };
        let a = proxy("a");
        let providers = vec![
            provider("p1", vec![a.clone(), proxy("b"), proxy("a")]),
            provider("p2", vec![proxy("b"), proxy("c")]),
        ];
        let names: Vec<_> = get_proxies_from_providers(&providers, false)
            .await
            .iter()
            .map(|p| p.name().to_owned())
            .collect();
        assert_eq!(names, ["a", "b", "c"]);
        assert!(Arc::ptr_eq(
            &get_proxies_from_providers(&providers, false).await[0],
            &a
        ));
    }
}
