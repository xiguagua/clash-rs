use std::sync::{Arc, PoisonError, RwLock};

use async_trait::async_trait;
use tracing::warn;

use crate::{
    Error,
    proxy::{
        AnyOutboundHandler, OutboundType,
        group::{Group, GroupProxyAPIResponse, SelectingGroup},
        utils::provider_helper::any_provider_empty,
    },
    session::Session,
};

#[async_trait]
pub trait SelectorControl {
    async fn select(&self, name: &str) -> Result<(), Error>;
    #[cfg(test)]
    async fn current(&self) -> String;
}

pub type ThreadSafeSelectorControl = Arc<dyn SelectorControl + Send + Sync>;

pub struct Handler {
    group: Group,
    udp: bool,
    /// Name of the selected proxy; `None` means the first one. Stored by name
    /// so a provider refresh that reorders its proxies keeps the selection.
    selected: RwLock<Option<String>>,
    route_epoch: Option<Arc<portable_atomic::AtomicU64>>,
}

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Selector")
            .field("name", &self.group.name)
            .finish()
    }
}

impl Handler {
    pub async fn new(group: Group, udp: bool, selected: Option<String>) -> Self {
        // Checked first, so a load finishing meanwhile keeps the selection.
        let loading = any_provider_empty(&group.providers).await;
        let proxies = group.proxies(false).await;
        // A stored selection that no longer exists falls back to the first
        // proxy, unless a provider that may have it is still loading.
        let selected =
            selected.filter(|s| loading || proxies.iter().any(|p| p.name() == s));

        Self {
            group,
            udp,
            selected: RwLock::new(selected),
            route_epoch: None,
        }
    }

    pub(crate) fn with_route_epoch(
        mut self,
        route_epoch: Arc<portable_atomic::AtomicU64>,
    ) -> Self {
        self.route_epoch = Some(route_epoch);
        self
    }

    fn selected_name(&self) -> Option<String> {
        self.selected
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    async fn selected_proxy(&self, touch: bool) -> Option<AnyOutboundHandler> {
        let proxies = self.group.proxies(touch).await;
        let Some(name) = self.selected_name() else {
            return proxies.first().cloned();
        };
        if let Some(proxy) = proxies.iter().find(|p| p.name() == name) {
            return Some(proxy.clone());
        }
        if any_provider_empty(&self.group.providers).await {
            // Fail rather than send traffic through a proxy (or DIRECT) the
            // user did not select.
            warn!("selected proxy `{}` not loaded yet", name);
            return None;
        }
        warn!("selected proxy `{}` not found", name);
        // The selected proxy is gone (e.g. removed by a provider refresh):
        // use the first one.
        proxies.first().cloned()
    }
}

#[async_trait]
impl SelectorControl for Handler {
    async fn select(&self, name: &str) -> Result<(), Error> {
        let proxies = self.group.proxies(false).await;
        if proxies.iter().any(|x| x.name() == name) {
            *self
                .selected
                .write()
                .unwrap_or_else(PoisonError::into_inner) = Some(name.to_owned());
            if let Some(epoch) = &self.route_epoch {
                epoch.fetch_add(1, portable_atomic::Ordering::Release);
            }
            Ok(())
        } else {
            Err(Error::Operation(format!("proxy {name} not found")))
        }
    }

    #[cfg(test)]
    async fn current(&self) -> String {
        self.selected_proxy(false)
            .await
            .map(|p| p.name().to_owned())
            .unwrap_or_else(|| "<none>".to_owned())
    }
}

impl SelectingGroup for Handler {
    const PROTO: OutboundType = OutboundType::Selector;
    const RELAYS_UDP: bool = true;

    async fn pick(&self, _: &Session, _udp: bool) -> Option<AnyOutboundHandler> {
        self.selected_proxy(true).await
    }

    async fn carries_udp(&self) -> bool {
        if !self.udp {
            return false;
        }
        match self.selected_proxy(false).await {
            Some(selected) => selected.support_udp().await,
            None => false,
        }
    }
}

#[async_trait]
impl GroupProxyAPIResponse for Handler {
    fn group(&self) -> &Group {
        &self.group
    }

    async fn get_active_proxy(&self) -> Option<AnyOutboundHandler> {
        self.selected_proxy(false).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::proxy::{
        group::{Group, selector::ThreadSafeSelectorControl},
        mocks::{MockDummyOutboundHandler, MockDummyProxyProvider},
    };

    #[tokio::test]
    async fn test_selector_control() {
        let mut mock_provider = MockDummyProxyProvider::new();
        mock_provider
            .expect_name()
            .return_const("provider1".to_owned());

        mock_provider.expect_proxies().returning(|| {
            let mut proxy1 = MockDummyOutboundHandler::new();
            proxy1.expect_name().return_const("provider1".to_owned());
            let mut proxy2 = MockDummyOutboundHandler::new();
            proxy2.expect_name().return_const("provider2".to_owned());
            vec![Arc::new(proxy1), Arc::new(proxy2)]
        });

        let handler = super::Handler::new(
            Group {
                name: "test".to_owned(),
                providers: vec![Arc::new(mock_provider)],
                ..Default::default()
            },
            false,
            None,
        )
        .await;

        let outbound_handler = Arc::new(handler);
        let selector_control: ThreadSafeSelectorControl = outbound_handler.clone();

        assert_eq!(selector_control.current().await, "provider1".to_owned());
        assert_eq!(
            outbound_handler.selected_proxy(false).await.unwrap().name(),
            "provider1".to_owned()
        );

        selector_control.select("provider2").await.unwrap();

        assert_eq!(selector_control.current().await, "provider2".to_owned());
        assert_eq!(
            outbound_handler.selected_proxy(false).await.unwrap().name(),
            "provider2".to_owned()
        );

        let fail = selector_control.select("provider3").await;
        assert!(fail.is_err());
    }

    /// A provider refresh that reorders proxies must not change the selection.
    #[tokio::test]
    async fn test_selection_survives_reorder() {
        use super::SelectorControl;
        use std::sync::atomic::{AtomicBool, Ordering};

        let reversed = Arc::new(AtomicBool::new(false));
        let reversed_in_provider = reversed.clone();
        let mut mock_provider = MockDummyProxyProvider::new();
        mock_provider
            .expect_name()
            .return_const("provider1".to_owned());
        mock_provider.expect_proxies().returning(move || {
            let mut names = vec!["a", "b", "c"];
            if reversed_in_provider.load(Ordering::Relaxed) {
                names.reverse();
            }
            names
                .into_iter()
                .map(|n| {
                    let mut p = MockDummyOutboundHandler::new();
                    p.expect_name().return_const(n.to_owned());
                    Arc::new(p) as _
                })
                .collect()
        });

        let handler = super::Handler::new(
            Group {
                name: "test".to_owned(),
                providers: vec![Arc::new(mock_provider)],
                ..Default::default()
            },
            false,
            Some("b".to_owned()),
        )
        .await;
        assert_eq!(handler.current().await, "b");

        handler.select("a").await.unwrap();
        assert_eq!(handler.current().await, "a");

        // The refresh moves "a" from first to last place.
        reversed.store(true, Ordering::Relaxed);
        assert_eq!(handler.current().await, "a");
        assert_eq!(handler.selected_proxy(false).await.unwrap().name(), "a");
    }

    /// A stored selection from a provider that has not loaded yet is kept,
    /// and nothing else is used in its place meanwhile.
    #[tokio::test]
    async fn stored_selection_waits_for_its_provider() {
        use super::SelectorControl;
        use std::sync::atomic::{AtomicBool, Ordering};

        let provider = |names: &'static [&'static str], loaded: Arc<AtomicBool>| {
            let mut provider = MockDummyProxyProvider::new();
            provider.expect_proxies().returning(move || {
                if !loaded.load(Ordering::Relaxed) {
                    return vec![];
                }
                names
                    .iter()
                    .map(|n| {
                        let mut p = MockDummyOutboundHandler::new();
                        p.expect_name().return_const((*n).to_owned());
                        Arc::new(p) as _
                    })
                    .collect()
            });
            Arc::new(provider)
        };
        let loaded = Arc::new(AtomicBool::new(false));
        let handler = super::Handler::new(
            Group {
                name: "test".to_owned(),
                providers: vec![
                    provider(&["DIRECT"], Arc::new(AtomicBool::new(true))),
                    provider(&["a", "b"], loaded.clone()),
                ],
                ..Default::default()
            },
            false,
            Some("b".to_owned()),
        )
        .await;
        assert_eq!(handler.current().await, "<none>");

        loaded.store(true, Ordering::Relaxed);
        assert_eq!(handler.current().await, "b");
    }

    #[tokio::test]
    async fn test_selector_empty_provider() {
        let mut mock_provider = MockDummyProxyProvider::new();
        mock_provider
            .expect_name()
            .return_const("provider1".to_owned());
        mock_provider.expect_proxies().returning(Vec::new);

        let handler = super::Handler::new(
            Group {
                name: "test-empty".to_owned(),
                providers: vec![Arc::new(mock_provider)],
                ..Default::default()
            },
            true,
            None,
        )
        .await;

        let handler = Arc::new(handler);
        let selector_control: ThreadSafeSelectorControl = handler.clone();

        assert_eq!(selector_control.current().await, "<none>".to_owned());
        assert!(handler.selected_proxy(false).await.is_none());
        assert!(selector_control.select("provider1").await.is_err());
    }
}
