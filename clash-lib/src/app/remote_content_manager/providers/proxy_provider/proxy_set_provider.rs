use super::ProxyProvider;
use crate::{
    Error,
    app::remote_content_manager::{
        healthcheck::HealthCheck,
        providers::{
            Provider, ProviderType, ProviderVehicleType, ThreadSafeProviderVehicle,
            fetcher::Fetcher,
        },
    },
    common::errors::map_io_error,
    config::{internal::proxy::OutboundProxyProtocol, safe_paths::SafePaths, yaml},
    proxy::{
        AnyOutboundHandler, Plugins, reject,
        utils::{DialerConnector, OutboundHandlerRegistry},
    },
};
use async_trait::async_trait;
use erased_serde::Serialize as ESerialize;
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use serde_yaml::Value;
use std::{collections::HashMap, sync::Arc, time::Duration};
use tracing::{debug, warn};

#[derive(Serialize, Deserialize, Debug, Clone)]
struct ProviderScheme {
    #[serde(rename = "proxies")]
    proxies: Option<Vec<HashMap<String, Value>>>,
}

type ProxyUpdater = Box<
    dyn Fn(Vec<AnyOutboundHandler>) -> BoxFuture<'static, ()>
        + Send
        + Sync
        + 'static,
>;
type ProxyParser = Box<
    dyn Fn(&[u8]) -> anyhow::Result<Vec<AnyOutboundHandler>> + Send + Sync + 'static,
>;

pub struct ProxySetProvider {
    fetcher: Fetcher<ProxyUpdater, ProxyParser>,
    hc: Arc<HealthCheck>,
    inner: Arc<tokio::sync::RwLock<Vec<AnyOutboundHandler>>>,
}

impl ProxySetProvider {
    /// Create a proxy-set provider.
    ///
    /// `cwd` is the directory used to resolve relative paths in provider
    /// contents (currently Tailscale's `state-dir`). Pass `None` to leave
    /// such paths unresolved, as tests do. The parameter remains in the
    /// signature when the `tailscale` feature is disabled so that call sites
    /// stay feature-independent.
    pub fn new(
        name: String,
        interval: Duration,
        vehicle: ThreadSafeProviderVehicle,
        hc: HealthCheck,
        registry: Option<OutboundHandlerRegistry>,
        cwd: Option<std::path::PathBuf>,
        plugins: Plugins,
    ) -> anyhow::Result<Self> {
        let hc = Arc::new(hc);

        if hc.auto() {
            let hc = hc.clone();
            debug!("kicking off healthcheck for: {}", &name);
            tokio::spawn(async move {
                hc.kick_off().await;
            });
        }

        let inner = Arc::new(tokio::sync::RwLock::new(Vec::new()));

        let inner_clone = inner.clone();

        let n = name.clone();
        let hc_updater = hc.clone();
        // Weak: the registry holds the groups that hold this provider, so a
        // strong reference would keep the whole old config alive after a
        // reload.
        let registry = registry.as_ref().map(Arc::downgrade).unwrap_or_default();
        let updater: ProxyUpdater = Box::new(
            move |input: Vec<AnyOutboundHandler>| -> BoxFuture<'static, ()> {
                let hc = hc_updater.clone();
                let n = n.clone();
                let inner = inner_clone.clone();
                let registry = registry.clone();
                Box::pin(async move {
                    for handler in &input {
                        DialerConnector::register(
                            handler,
                            registry.clone(),
                            Arc::downgrade(&inner),
                        )
                        .await;
                    }
                    debug!("updating {} proxies for: {}", n, input.len());
                    // Both lists change together, even if this is cancelled.
                    let mut proxies = inner.write().await;
                    hc.update(input.clone()).await;
                    *proxies = input;
                    drop(proxies);
                    hc.bump_route_epoch();
                    if hc.auto() {
                        tokio::spawn(async move {
                            hc.cancel_token()
                                .run_until_cancelled(hc.check(false))
                                .await;
                        });
                    }
                })
            },
        );

        let n = name.clone();
        let parser: ProxyParser = Box::new(
            move |input: &[u8]| -> anyhow::Result<Vec<AnyOutboundHandler>> {
                let scheme: ProviderScheme = yaml::parse(input)
                    .map_err(anyhow::Error::from)
                    .and_then(|value| Ok(serde_yaml::from_value(value)?))
                    .map_err(|x| {
                        Error::InvalidConfig(format!(
                            "proxy provider parse error {n}: {x}"
                        ))
                    })?;
                let proxies = scheme.proxies.ok_or_else(|| {
                    Error::InvalidConfig(format!("{n}: proxies is empty"))
                })?;
                let policy = SafePaths::current();
                let listed = !proxies.is_empty();
                let mut usable = false;
                let mut error = None;
                let handlers: Vec<_> = proxies
                    .into_iter()
                    .filter_map(|x| match OutboundProxyProtocol::try_from(x) {
                        #[cfg(feature = "plugin")]
                        Ok(OutboundProxyProtocol::Plugin(p))
                            if !plugins.contains(&p.plugin) =>
                        {
                            warn!(
                                provider = n.as_str(),
                                "skipping proxy {} with unknown type `{}`",
                                p.name,
                                p.plugin
                            );
                            None
                        }
                        Ok(p) => Some(p),
                        Err(e) => {
                            warn!(
                                provider = n.as_str(),
                                "skipping proxy due to parse error: {e}"
                            );
                            None
                        }
                    })
                    .map(|mut x| {
                        let name = x.name().to_owned();
                        let build = || {
                            if let Some(root) = policy {
                                root.outbound(&mut x)?;
                            }
                            #[cfg(feature = "naive")]
                            if let OutboundProxyProtocol::Naive(config) = &x {
                                config.validate_provider_options()?;
                            }
                            x.into_handler(cwd.as_deref(), &plugins)
                        };
                        match build() {
                            Ok(handler) => {
                                usable = true;
                                handler
                            }
                            // Without it, a group that selected this proxy
                            // would use another member, such as DIRECT.
                            Err(e) => {
                                warn!(
                                    provider = n.as_str(),
                                    "proxy {name} rejects all traffic: {e}"
                                );
                                error = Some(e);
                                Arc::new(reject::Handler::new(&name))
                            }
                        }
                    })
                    .collect();
                // Keep the previous proxies if none of the new ones work.
                if !usable && listed {
                    return Err(error
                        .unwrap_or_else(|| {
                            Error::InvalidConfig(format!("{n}: no usable proxy"))
                        })
                        .into());
                }
                Ok(handlers)
            },
        );

        // Polling stops with the health check's token, i.e. also when a reload
        // stops this configuration's ProxyHealth.
        let fetcher = Fetcher::new(name, interval, vehicle, parser, Some(updater))
            .with_cancel_token(hc.cancel_token());
        Ok(Self { fetcher, hc, inner })
    }
}

#[async_trait]
impl Provider for ProxySetProvider {
    fn name(&self) -> &str {
        self.fetcher.name()
    }

    fn vehicle_type(&self) -> ProviderVehicleType {
        self.fetcher.vehicle_type()
    }

    fn typ(&self) -> ProviderType {
        ProviderType::Proxy
    }

    async fn initialize(&self) -> std::io::Result<()> {
        self.fetcher.start().await.map_err(map_io_error)
    }

    async fn update(&self) -> std::io::Result<()> {
        let changed = self.fetcher.update().await.map_err(map_io_error)?;
        debug!("{} updated, changed? {}", self.name(), changed);
        Ok(())
    }

    async fn as_map(&self) -> HashMap<String, Box<dyn ESerialize + Send>> {
        let mut m: HashMap<String, Box<dyn ESerialize + Send>> = HashMap::new();

        m.insert("name".to_owned(), Box::new(self.name().to_string()));
        m.insert("type".to_owned(), Box::new(self.typ().to_string()));
        m.insert(
            "vehicleType".to_owned(),
            Box::new(self.vehicle_type().to_string()),
        );

        m.insert(
            "updatedAt".to_owned(),
            Box::new(self.fetcher.updated_at().await),
        );

        m
    }
}

#[async_trait]
impl ProxyProvider for ProxySetProvider {
    async fn proxies(&self) -> Vec<AnyOutboundHandler> {
        self.inner.read().await.clone()
    }

    async fn touch(&self) {
        self.hc.touch().await;
    }

    async fn healthcheck(&self) {
        self.hc.check(true).await;
    }

    fn healthcheck_url(&self) -> Option<&str> {
        Some(self.hc.url())
    }
}

#[cfg(test)]
mod tests {
    use crate::proxy::OutboundType;
    use std::{sync::Arc, time::Duration};

    use tokio::time::sleep;

    use crate::app::{
        dns::MockClashResolver,
        remote_content_manager::{
            ProxyHealth,
            healthcheck::HealthCheck,
            providers::{
                MockProviderVehicle, Provider, ProviderVehicleType,
                proxy_provider::{
                    ProxyProvider, proxy_set_provider::ProxySetProvider,
                },
            },
        },
    };

    #[cfg(feature = "naive")]
    #[tokio::test]
    async fn naive_provider_rejects_local_paths_and_accepts_inline_ca() {
        use serde_json::json;

        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("provider.yaml");
        let pem = rcgen::generate_simple_self_signed(vec!["localhost".into()])
            .unwrap()
            .cert
            .pem();
        std::fs::write(dir.path().join("ca.pem"), &pem).unwrap();
        let payload = |field: &str, value: &str| {
            let mut proxy = json!({
                "type": "naive", "name": "test", "server": "localhost",
                "port": 443, "username": "user", "password": "test"
            });
            proxy[field] = json!(value);
            serde_json::to_vec(&json!({ "proxies": [proxy] })).unwrap()
        };

        let cached = payload("ca-cert", &pem);
        std::fs::write(&cache, &cached).unwrap();
        let mut vehicle = MockProviderVehicle::new();
        vehicle
            .expect_path()
            .return_const(cache.to_str().unwrap().to_owned());
        vehicle.expect_typ().return_const(ProviderVehicleType::Http);
        for (field, value) in [
            ("cronet-lib-path", "custom-library"),
            ("ca-cert", "ca.pem"),
            ("ca-cert", "-----BEGIN CERTIFICATE-----"),
        ] {
            let content = payload(field, value);
            vehicle
                .expect_read()
                .once()
                .return_once(move || Ok(content));
        }
        let hc = HealthCheck::new(
            vec![],
            "http://localhost".into(),
            0,
            true,
            ProxyHealth::for_test(Arc::new(MockClashResolver::new())),
        );
        let provider = ProxySetProvider::new(
            "test".into(),
            Duration::ZERO,
            Arc::new(vehicle),
            hc,
            None,
            Some(dir.path().into()),
            Default::default(),
        )
        .unwrap();

        let proxies = provider.fetcher.initial().await.unwrap();
        assert_eq!(proxies.len(), 1);
        assert_eq!(proxies[0].name(), "test");
        for message in ["cronet-lib-path", "inline PEM", "ca-cert"] {
            let error = provider.update().await.unwrap_err();
            assert!(error.to_string().contains(message), "{error}");
            assert_eq!(std::fs::read(&cache).unwrap(), cached);
        }
    }

    /// WebSocket without its options cannot be built.
    #[tokio::test]
    async fn an_invalid_proxy_rejects_and_keeps_the_valid_ones() -> anyhow::Result<()>
    {
        let good = "{name: good, type: socks5, server: a.test, port: 1}";
        let bad = "{name: bad, type: trojan, server: a.test, port: 1, password: p, \
                   network: ws}";
        let dir = tempfile::tempdir()?;
        let unreadable = "{name: unreadable, type: trojan}";
        for (proxies, expected) in [
            (
                format!("[{bad}, {good}]"),
                Some(vec![("bad".to_owned(), true), ("good".to_owned(), false)]),
            ),
            (format!("[{bad}]"), None),
            (format!("[{unreadable}]"), None),
            ("[]".to_owned(), Some(vec![])),
            (
                format!("[&base {good}, {{name: merged, port: 2, <<: *base}}]"),
                Some(vec![
                    ("good".to_owned(), false),
                    ("merged".to_owned(), false),
                ]),
            ),
        ] {
            let file = dir.path().join("provider.yaml");
            std::fs::write(&file, format!("proxies: {proxies}"))?;
            let mut vehicle = MockProviderVehicle::new();
            vehicle
                .expect_path()
                .return_const(file.to_string_lossy().into_owned());
            vehicle.expect_typ().return_const(ProviderVehicleType::File);
            let content = std::fs::read(&file)?;
            vehicle.expect_read().returning(move || Ok(content.clone()));
            let hc = HealthCheck::new(
                vec![],
                "http://localhost".into(),
                0,
                true,
                ProxyHealth::for_test(Arc::new(MockClashResolver::new())),
            );
            let provider = ProxySetProvider::new(
                "test".into(),
                Duration::ZERO,
                Arc::new(vehicle),
                hc,
                None,
                None,
                Default::default(),
            )?;
            let loaded = provider.fetcher.initial().await.ok().map(|proxies| {
                proxies
                    .iter()
                    .map(|p| {
                        let rejects = matches!(p.proto(), OutboundType::Reject);
                        (p.name().to_owned(), rejects)
                    })
                    .collect::<Vec<_>>()
            });
            assert_eq!(loaded, expected);
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_proxy_set_provider() {
        let mut mock_vehicle = MockProviderVehicle::new();

        mock_vehicle.expect_read().returning(|| {
            Ok(r#"
proxies:
  - name: "socks5"
    type: socks5
    server: localhost
    port: 1080
    udp: true
"#
            .as_bytes()
            .to_vec())
        });
        mock_vehicle
            .expect_path()
            .return_const("/tmp/test_proxy_set_provider".to_owned());
        mock_vehicle
            .expect_typ()
            .return_const(ProviderVehicleType::File);

        let vehicle = Arc::new(mock_vehicle);

        let mock_resolver = MockClashResolver::new();

        let latency_manager = ProxyHealth::for_test(Arc::new(mock_resolver));
        let hc = HealthCheck::new(
            vec![],
            "http://www.google.com".to_owned(),
            0,
            true,
            latency_manager.clone(),
        );

        let provider = ProxySetProvider::new(
            "test".to_owned(),
            Duration::from_secs(1),
            vehicle,
            hc,
            None,
            None,
            Default::default(),
        )
        .unwrap();

        assert_eq!(provider.proxies().await.len(), 0);

        provider.initialize().await.unwrap();

        sleep(Duration::from_secs_f64(1.5)).await;

        assert_eq!(provider.proxies().await.len(), 1);
    }
}
