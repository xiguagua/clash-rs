use super::utils::proxy_groups_dag_sort;
use crate::{
    Error,
    app::{
        dns::ThreadSafeDNSResolver,
        profile::ThreadSafeCacheFile,
        remote_content_manager::{
            ProxyHealth,
            healthcheck::HealthCheck,
            providers::{
                ProviderVehicleType, ThreadSafeProviderVehicle, file_vehicle,
                http_vehicle,
                proxy_provider::{
                    ArcProxyProvider, PlainProvider, ProxySetProvider,
                },
            },
        },
    },
    config::internal::proxy::{
        OutboundGroupProtocol, OutboundProxyProtocol, OutboundProxyProviderDef,
        PROXY_DIRECT, PROXY_GLOBAL, PROXY_REJECT,
    },
    proxy::{
        AnyOutboundHandler, OutboundHandler, Plugins, fallback,
        group::{Group, smart},
        loadbalance, reject, relay,
        selector::{self, SelectorControl, ThreadSafeSelectorControl},
        urltest,
        utils::{
            DialerConnector, OutboundHandlerRegistry, ProxyRateLimitConfig,
            RateLimiterRegistry,
        },
    },
};
use anyhow::Result;
use erased_serde::Serialize;
use hyper::Uri;
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Weak},
    time::Duration,
};
use tracing::{debug, error, info, warn};
use uuid::Uuid;

static RESERVED_PROVIDER_NAME: &str = "default";

pub struct OutboundManager {
    /// Shared registry used by both OutboundManager lookups and the DNS /
    /// HTTP bootstrap clients.  Populated at the end of `new()` and is the
    /// single source of truth for all handlers after initialization.
    registry: OutboundHandlerRegistry,
    /// name -> provider
    proxy_providers: HashMap<String, ArcProxyProvider>,
    proxy_health: ProxyHealth,
    selector_control: HashMap<String, ThreadSafeSelectorControl>,
    rate_limiter: RateLimiterRegistry,
}

pub(crate) struct OutboundManagerOptions {
    pub plain_outbounds: Vec<AnyOutboundHandler>,
    pub groups: Vec<OutboundGroupProtocol>,
    pub proxy_providers: HashMap<String, OutboundProxyProviderDef>,
    /// Proxies and groups in config order, which GLOBAL lists them in.
    pub proxy_names: Vec<String>,
    pub dns_resolver: ThreadSafeDNSResolver,
    pub cache_store: ThreadSafeCacheFile,
    pub cwd: String,
    pub proxy_health: ProxyHealth,
    /// Filled with every outbound and group once they are loaded.
    pub outbound_registry: OutboundHandlerRegistry,
    pub plugins: Plugins,
    pub proxy_rate_limits: HashMap<String, ProxyRateLimitConfig>,
}

static DEFAULT_LATENCY_TEST_URL: &str = "http://www.gstatic.com/generate_204";

pub type ThreadSafeOutboundManager = Arc<OutboundManager>;

/// Init process:
/// 1. Load all plaint outbounds from config using the unbounded function
///    `load_plain_outbounds`, so that any bootstrap proxy can be used to
///    download datasets
/// 2. Load all proxy providers from config, this should happen before loading
///    groups as groups my reference providers with `use_provider`
/// 3. Finally load all groups, and create `PlainProvider` for each explicit
///    referenced proxies in each group and register them in the
///    `proxy_providers` map.
/// 4. Create a `PlainProvider` for the global proxy set, which is the GLOBAL
///    selector, which should contain all plain outbound + provider proxies +
///    groups
///
/// Note that the `PlainProvider` is a special provider that contains plain
/// proxies for API compatibility with actual remote providers.
/// TODO: refactor this giant class
impl OutboundManager {
    pub(crate) async fn new(
        OutboundManagerOptions {
            plain_outbounds,
            groups,
            proxy_providers,
            proxy_names,
            dns_resolver,
            cache_store,
            cwd,
            proxy_health,
            outbound_registry,
            plugins,
            proxy_rate_limits,
        }: OutboundManagerOptions,
    ) -> Result<Self, Error> {
        // Build all handlers in a plain HashMap during initialization.
        // Once fully assembled it is written into the shared registry so that
        // DNS clients and the HTTP client can look up any handler by name.
        let mut handlers: HashMap<String, AnyOutboundHandler> = HashMap::new();
        let provider_registry = HashMap::new();
        let selector_control = HashMap::new();
        let rate_limiter = RateLimiterRegistry::with_configs(proxy_rate_limits);
        let plain_outbounds: Vec<AnyOutboundHandler> = plain_outbounds
            .into_iter()
            .map(|h| rate_limiter.wrap(h))
            .collect();

        // Before the providers load, which writes their caches.
        if let Some(group) = groups.iter().find(|group| {
            group.proxies().is_some_and(|x| !x.is_empty())
                && proxy_providers.contains_key(group.name())
        }) {
            return Err(Error::InvalidConfig(format!(
                "proxy group `{}` lists `proxies`, so it can't have the same name \
                 as a proxy provider: rename one of them",
                group.name()
            )));
        }

        let mut m = Self {
            registry: outbound_registry,
            proxy_health,
            selector_control,
            proxy_providers: provider_registry,
            rate_limiter,
        };

        // Before the health checks start.
        for outbound in &plain_outbounds {
            DialerConnector::register(
                outbound,
                Arc::downgrade(&m.registry),
                Weak::new(),
            )
            .await;
        }

        debug!("initializing proxy providers");
        m.load_proxy_providers(cwd, proxy_providers, dns_resolver, plugins)
            .await?;

        debug!("initializing handlers");
        m.load_handlers(
            &mut handlers,
            plain_outbounds,
            groups,
            proxy_names,
            cache_store,
        )
        .await?;

        for name in m.rate_limiter.config_names() {
            if !handlers.contains_key(name) {
                warn!(
                    proxy = %name,
                    "proxy-rate-limits entry does not match any wrapped proxy or group"
                );
            }
        }

        m.check_dialers(&handlers).await?;

        // Replace the shared registry with the freshly assembled handler map.
        // Using `clone()` + `*reg = ...` ensures stale entries from previous
        // initialisation rounds (e.g. across hot reloads) are removed.
        {
            let mut reg = m.registry.write().await;
            *reg = handlers
                .iter()
                .map(|(k, v)| {
                    debug!("registering outbound '{}' in bootstrap registry", k);
                    (k.clone(), v.clone())
                })
                .collect();
        }

        Ok(m)
    }

    /// Instance-scoped generation counter bumped on any outbound/group mutation.
    #[inline]
    pub(crate) fn route_epoch(&self) -> u64 {
        self.proxy_health.route_epoch()
    }

    /// Look up a handler by name. Returns `None` when the name is not
    /// registered.  The registry is read under a shared lock, so this method
    /// is `async` — callers must `.await` the result.
    /// If not found in the static registry, searches in proxy providers.
    pub async fn get_outbound(&self, name: &str) -> Option<AnyOutboundHandler> {
        if let Some(h) = self.registry.read().await.get(name).cloned() {
            return Some(h);
        }
        for provider in self.proxy_providers.values() {
            for proxy in provider.proxies().await {
                if proxy.name() == name {
                    return Some(proxy);
                }
            }
        }
        None
    }

    /// this doesn't populate history/liveness information
    pub fn get_proxy_provider(&self, name: &str) -> Option<ArcProxyProvider> {
        self.proxy_providers.get(name).cloned()
    }

    // API handles start
    pub fn get_selector_control(
        &self,
        name: &str,
    ) -> Option<ThreadSafeSelectorControl> {
        self.selector_control.get(name).cloned()
    }

    pub async fn get_groups(&self) -> Vec<AnyOutboundHandler> {
        let Some(global) = self.get_outbound(PROXY_GLOBAL).await else {
            return vec![];
        };
        // The first provider of GLOBAL has the static handlers in profile
        // order.
        let mut groups = match global
            .try_as_group_handler()
            .and_then(|group| group.group().providers.first())
        {
            Some(provider) => provider.proxies().await,
            None => vec![],
        };
        groups.retain(|p| {
            p.name() != PROXY_GLOBAL && p.try_as_group_handler().is_some()
        });
        groups.push(global);
        groups
    }

    /// Get all proxies in the manager, excluding those in providers.
    pub async fn get_proxies(&self) -> HashMap<String, Box<dyn Serialize + Send>> {
        let mut r = HashMap::new();

        // Snapshot the registry without holding the lock across async calls.
        let handlers: Vec<(String, AnyOutboundHandler)> = self
            .registry
            .read()
            .await
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        for (k, v) in handlers {
            let mut m = if let Some(g) = v.try_as_group_handler() {
                g.as_map().await
            } else if let Some(p) = v.try_as_plain_handler() {
                p.as_map().await
            } else {
                HashMap::new()
            };

            self.apply_common_proxy_fields(&mut m, &v, &k).await;

            r.insert(k.clone(), Box::new(m) as _);
        }

        r
    }

    pub async fn get_proxy(
        &self,
        proxy: &AnyOutboundHandler,
    ) -> HashMap<String, Box<dyn Serialize + Send>> {
        let mut r = if let Some(g) = proxy.try_as_group_handler() {
            g.as_map().await
        } else if let Some(p) = proxy.try_as_plain_handler() {
            p.as_map().await
        } else {
            HashMap::new()
        };
        self.apply_common_proxy_fields(&mut r, proxy, proxy.name())
            .await;

        r
    }

    async fn apply_common_proxy_fields(
        &self,
        m: &mut HashMap<String, Box<dyn Serialize + Send>>,
        proxy: &AnyOutboundHandler,
        name: &str,
    ) {
        let (alive, history, extra) =
            self.proxy_health.alive_and_history(proxy).await;
        let support_udp = proxy.support_udp().await;

        let id = Uuid::new_v5(&Uuid::NAMESPACE_OID, name.as_bytes());
        m.insert("id".to_string(), Box::new(id.to_string()));
        m.insert("history".to_string(), Box::new(history));
        m.insert("alive".to_string(), Box::new(alive));
        m.insert("name".to_string(), Box::new(name.to_owned()));
        m.insert("type".to_string(), Box::new(proxy.proto().to_string()));
        m.insert("udp".to_string(), Box::new(support_udp));
        m.insert("uot".to_string(), Box::new(false));
        m.insert("xudp".to_string(), Box::new(false));
        m.insert("tfo".to_string(), Box::new(false));
        m.insert("mptcp".to_string(), Box::new(false));
        m.insert("smux".to_string(), Box::new(false));
        m.insert("interface".to_string(), Box::new(""));
        m.insert("dialer-proxy".to_string(), Box::new(""));
        m.insert("routing-mark".to_string(), Box::new(0));
        m.insert("provider-name".to_string(), Box::new(""));
        // Dashboards read the delays of each group's test URL from here.
        m.insert("extra".to_string(), Box::new(extra));
    }

    /// Wraps [`ProxyHealth::check`] so that `proxy_health` is not exposed.
    ///
    /// `force` is forwarded to [`ProxyHealth::check`]: `true` for manual
    /// user-triggered latency tests (bypass backoff, test every node),
    /// `false` for automatic health checks (honour backoff for dead nodes).
    pub async fn url_test(
        &self,
        outbounds: &Vec<AnyOutboundHandler>,
        url: &str,
        timeout: Duration,
        force: bool,
    ) -> Vec<std::io::Result<(Duration, Duration)>> {
        let proxy_health = self.proxy_health.clone();
        proxy_health
            .check(outbounds, url, Some(timeout), force)
            .await
    }

    /// Stop the background tasks of this configuration: health checks,
    /// provider refreshes and group persistence. Called when the
    /// configuration is replaced or shut down; handlers keep working for
    /// connections still in flight.
    pub fn stop(&self) {
        self.proxy_health.stop();
    }

    pub(crate) fn unified_delay(&self) -> &std::sync::atomic::AtomicBool {
        &self.proxy_health.unified_delay
    }

    pub fn get_proxy_providers(&self) -> HashMap<String, ArcProxyProvider> {
        self.proxy_providers.clone()
    }

    // API handlers end

    /// Every `dialer-proxy` in the config must exist. One in a provider doesn't
    /// keep the config from loading: its proxy fails to connect.
    async fn check_dialers(
        &self,
        handlers: &HashMap<String, AnyOutboundHandler>,
    ) -> Result<(), Error> {
        for dialer in handlers.values().filter_map(|h| h.support_dialer()) {
            if handlers.contains_key(dialer) {
                continue;
            }
            let mut found = false;
            for provider in self.proxy_providers.values() {
                found |= provider.proxies().await.iter().any(|p| p.name() == dialer);
            }
            if !found {
                return Err(Error::InvalidConfig(format!(
                    "connector {dialer} not found"
                )));
            }
        }
        Ok(())
    }

    /// Load the plain (non-group) outbounds at startup.
    ///
    /// One that can't be built rejects its traffic: without a handler of that
    /// name, the traffic would go DIRECT.
    pub fn load_plain_outbounds(
        outbounds: Vec<OutboundProxyProtocol>,
        cwd: &std::path::Path,
        plugins: &Plugins,
    ) -> Vec<AnyOutboundHandler> {
        outbounds
            .into_iter()
            .map(|outbound| {
                let name = outbound.name().to_owned();
                outbound
                    .into_handler(Some(cwd), plugins)
                    .unwrap_or_else(|e| {
                        error!("outbound {name} rejects all traffic: {e}");
                        Arc::new(reject::Handler::new(&name))
                    })
            })
            .collect()
    }
}

impl OutboundManager {
    /// Load handlers from the provided outbound protocols and groups.
    /// handlers in proxy_providers are not loaded here as they are stored in
    /// the provider separately.
    async fn load_handlers(
        &mut self,
        handlers: &mut HashMap<String, AnyOutboundHandler>,
        outbounds: Vec<AnyOutboundHandler>,
        outbound_groups: Vec<OutboundGroupProtocol>,
        proxy_names: Vec<String>,
        cache_store: ThreadSafeCacheFile,
    ) -> Result<(), Error> {
        handlers.extend(outbounds.into_iter().map(|h| {
            let name = h.name().to_owned();
            (name, h)
        }));

        self.load_group_outbounds(handlers, outbound_groups, cache_store.clone())
            .await?;

        // insert GLOBAL
        let mut g = vec![];
        let mut keys = handlers.keys().collect::<Vec<_>>();
        keys.sort_by(|a, b| {
            proxy_names
                .iter()
                .position(|x| &x == a)
                .cmp(&proxy_names.iter().position(|x| &x == b))
        });
        for name in keys {
            g.push(handlers.get(name).unwrap().clone());
        }
        let hc = HealthCheck::new(
            g.clone(),
            DEFAULT_LATENCY_TEST_URL.to_owned(),
            0, // this is a manual HC
            true,
            self.proxy_health.clone(),
        );

        let pd: ArcProxyProvider =
            Arc::new(PlainProvider::new(PROXY_GLOBAL.to_owned(), g, hc)?);

        let stored_selection = cache_store.get_selected(PROXY_GLOBAL).await;
        let mut providers: Vec<ArcProxyProvider> = vec![pd.clone()];
        for p in self.proxy_providers.values() {
            let vehicle_type = p.vehicle_type();
            if matches!(
                vehicle_type,
                ProviderVehicleType::Http | ProviderVehicleType::File
            ) {
                providers.push(p.clone());
            }
        }

        let global = selector::Handler::new(
            Group {
                name: PROXY_GLOBAL.to_owned(),
                providers,
                ..Default::default()
            },
            true,
            stored_selection,
        )
        .await
        .with_route_epoch(self.proxy_health.route_epoch_handle());
        self.insert_selectable(handlers, Arc::new(global));

        // A configured provider of this name stays, the proxies of a group not.
        let configured = self
            .proxy_providers
            .get(RESERVED_PROVIDER_NAME)
            .is_some_and(|p| p.vehicle_type() != ProviderVehicleType::Compatible);
        if !configured {
            self.proxy_providers
                .insert(RESERVED_PROVIDER_NAME.to_owned(), pd);
        }

        Ok(())
    }

    /// Adds a group in which the user can pick the proxy.
    fn insert_selectable<G>(
        &mut self,
        handlers: &mut HashMap<String, AnyOutboundHandler>,
        group: Arc<G>,
    ) where
        G: OutboundHandler + SelectorControl + 'static,
    {
        let name = group.name().to_owned();
        self.selector_control.insert(name.clone(), group.clone());
        handlers.insert(name.clone(), group);
        self.rate_limiter.wrap_in_place(handlers, &name);
    }

    async fn load_group_outbounds(
        &mut self,
        handlers: &mut HashMap<String, AnyOutboundHandler>,
        outbound_groups: Vec<OutboundGroupProtocol>,
        cache_store: ThreadSafeCacheFile,
    ) -> Result<(), Error> {
        // Sort outbound groups to ensure dependencies are resolved
        let mut outbound_groups = outbound_groups;
        proxy_groups_dag_sort(&mut outbound_groups)?;

        // Initialize handlers for each outbound group protocol
        for outbound_group in outbound_groups.iter() {
            let name = outbound_group.name().to_owned();
            let group = Group {
                name: name.clone(),
                icon: outbound_group.icon().cloned(),
                test_url: outbound_group.health_check().url.map(str::to_owned),
                providers: self.build_group_providers(outbound_group, handlers)?,
            };
            let proxy_health = self.proxy_health.clone();
            let handler: AnyOutboundHandler = match outbound_group {
                OutboundGroupProtocol::Relay(_) => relay::Handler::new(group),
                OutboundGroupProtocol::Fallback(_) => {
                    Arc::new(fallback::Handler::new(group, proxy_health))
                }
                OutboundGroupProtocol::LoadBalance(proto) => {
                    Arc::new(loadbalance::Handler::new(
                        group,
                        proto.strategy.unwrap_or_default(),
                        proxy_health,
                    ))
                }
                OutboundGroupProtocol::Smart(proto) => Arc::new(
                    smart::Handler::new(
                        group,
                        smart::HandlerOptions {
                            udp: proto.udp.unwrap_or(true),
                            max_retries: proto.max_retries,
                            site_stickiness: proto.site_stickiness,
                            bandwidth_weight: proto.bandwidth_weight,
                        },
                        proxy_health,
                        cache_store.clone(),
                    )
                    .await,
                ),
                // `PUT /proxies/<group>` pins a node and stops the automatic
                // switching.
                OutboundGroupProtocol::UrlTest(proto) => {
                    let url_test = urltest::Handler::new(
                        group,
                        proto.tolerance.unwrap_or_default(),
                        cache_store.get_selected(&name).await,
                        proxy_health,
                    );
                    self.insert_selectable(handlers, Arc::new(url_test));
                    continue;
                }
                OutboundGroupProtocol::Select(proto) => {
                    let selector = selector::Handler::new(
                        group,
                        proto.udp.unwrap_or(true),
                        cache_store.get_selected(&name).await,
                    )
                    .await
                    .with_route_epoch(self.proxy_health.route_epoch_handle());
                    self.insert_selectable(handlers, Arc::new(selector));
                    continue;
                }
            };
            handlers.insert(name.clone(), handler);
            self.rate_limiter.wrap_in_place(handlers, &name);
        }

        Ok(())
    }

    /// The providers of `group`: first one for its own proxies, which is
    /// registered under the name of the group, then those it uses.
    fn build_group_providers(
        &mut self,
        group: &OutboundGroupProtocol,
        handlers: &HashMap<String, AnyOutboundHandler>,
    ) -> Result<Vec<ArcProxyProvider>, Error> {
        let name = group.name();
        let mut providers: Vec<ArcProxyProvider> = vec![];

        if let Some(proxies) = group.proxies()
            && !proxies.is_empty()
        {
            if name == PROXY_DIRECT || name == PROXY_REJECT {
                return Err(Error::InvalidConfig(format!(
                    "proxy group name `{name}` is reserved"
                )));
            }
            let proxies = proxies
                .iter()
                .map(|x| {
                    handlers.get(x).cloned().ok_or_else(|| {
                        Error::InvalidConfig(format!("proxy {x} not found"))
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;

            let check = group.health_check();
            let hc = HealthCheck::new(
                proxies.clone(),
                check.url.unwrap_or(DEFAULT_LATENCY_TEST_URL).to_owned(),
                check.interval,
                check.lazy,
                self.proxy_health.clone(),
            );
            let provider: ArcProxyProvider = Arc::new(
                PlainProvider::new(name.to_owned(), proxies, hc).map_err(|x| {
                    Error::InvalidConfig(format!("invalid provider config: {x}"))
                })?,
            );
            self.proxy_providers
                .insert(name.to_owned(), provider.clone());
            providers.push(provider);
        }

        for used in group.use_provider().into_iter().flatten() {
            // Fail this load (startup or reload) instead of exiting.
            let provider = self.get_proxy_provider(used).ok_or_else(|| {
                Error::InvalidConfig(format!(
                    "proxy group {name}: provider {used} not found"
                ))
            })?;
            providers.push(provider);
        }

        if providers.is_empty() {
            return Err(Error::InvalidConfig(format!(
                "proxy group {name} has no proxies"
            )));
        }
        Ok(providers)
    }

    async fn load_proxy_providers(
        &mut self,
        cwd: String,
        proxy_providers: HashMap<String, OutboundProxyProviderDef>,
        resolver: ThreadSafeDNSResolver,
        plugins: Plugins,
    ) -> Result<(), Error> {
        let proxy_health = &self.proxy_health;
        let provider_registry = &mut self.proxy_providers;
        let registry = self.registry.clone();
        // Shared by every provider closure below; cloning a `PathBuf` per
        // provider is cheap and keeps Tailscale `state-dir` resolution
        // consistent with plain outbounds.
        let provider_cwd = PathBuf::from(&cwd);
        let make_proxy_set_provider =
            move |name: &str,
                  vehicle: ThreadSafeProviderVehicle,
                  interval_secs: u64,
                  hc: HealthCheck|
                  -> Result<ArcProxyProvider, Error> {
                ProxySetProvider::new(
                    name.to_owned(),
                    Duration::from_secs(interval_secs),
                    vehicle,
                    hc,
                    Some(registry.clone()),
                    Some(provider_cwd.clone()),
                    plugins.clone(),
                )
                .map(|p| Arc::new(p) as ArcProxyProvider)
                .map_err(|x| {
                    Error::InvalidConfig(format!("invalid provider config: {x}"))
                })
            };

        for (name, provider) in proxy_providers.into_iter() {
            let (vehicle, interval_secs, health_check) = match provider {
                OutboundProxyProviderDef::Http(mut http) => {
                    let header = std::mem::take(&mut http.header);
                    let vehicle = http_vehicle::Vehicle::new(
                        http.url.parse::<Uri>().map_err(|e| {
                            Error::InvalidConfig(format!(
                                "proxy provider {name}: invalid url {}: {e}",
                                http.url
                            ))
                        })?,
                        http.cache_path().as_str(),
                        Some(cwd.as_str()),
                        header,
                        resolver.clone(),
                    );
                    (
                        Arc::new(vehicle) as ThreadSafeProviderVehicle,
                        http.interval.unwrap_or(86400),
                        http.health_check,
                    )
                }
                OutboundProxyProviderDef::File(file) => {
                    let vehicle = file_vehicle::Vehicle::new(
                        PathBuf::from(cwd.clone())
                            .join(&file.path)
                            .to_str()
                            .unwrap(),
                    );
                    (
                        Arc::new(vehicle) as ThreadSafeProviderVehicle,
                        file.interval.unwrap_or_default(),
                        file.health_check,
                    )
                }
            };

            let hc = HealthCheck::new(
                vec![],
                health_check
                    .as_ref()
                    .and_then(|h| h.url.clone())
                    .unwrap_or_else(|| {
                        "http://www.gstatic.com/generate_204".to_string()
                    }),
                match &health_check {
                    // An interval of 0 turns automatic checks off.
                    Some(h) if h.enable == Some(false) => 0,
                    h => h.as_ref().and_then(|h| h.interval).unwrap_or(300),
                },
                health_check.as_ref().and_then(|h| h.lazy).unwrap_or(true),
                proxy_health.clone(),
            );

            let provider =
                make_proxy_set_provider(&name, vehicle, interval_secs, hc)?;
            provider_registry.insert(name, provider);
        }

        for p in provider_registry.values() {
            let name = p.name();
            info!("initializing provider {}", name);
            match p.initialize().await {
                Ok(()) => info!("initialized provider {}", name),
                // Kept without proxies: it retries in the background.
                Err(err) => {
                    error!("failed to initialize proxy provider {}: {}", name, err)
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        app::{dns::MockClashResolver, profile::ThreadSafeCacheFile},
        config::internal::proxy::{
            self as proxy, OutboundFileProvider, OutboundGroupFallback,
            OutboundGroupProtocol, OutboundGroupSelect, OutboundGroupUrlTest,
        },
        proxy::{
            direct,
            mocks::{MockDummyOutboundHandler, MockDummyProxyProvider},
            utils::test_utils::noop::NoopResolver,
        },
        session::Session,
    };
    use std::sync::Arc;

    fn options() -> OutboundManagerOptions {
        OutboundManagerOptions {
            plain_outbounds: vec![],
            groups: vec![],
            proxy_providers: HashMap::new(),
            proxy_names: vec![],
            dns_resolver: Arc::new(MockClashResolver::new()),
            cache_store: ThreadSafeCacheFile::new("", false),
            cwd: ".".to_owned(),
            proxy_health: ProxyHealth::for_test(Arc::new(MockClashResolver::new())),
            outbound_registry: Default::default(),
            plugins: Default::default(),
            proxy_rate_limits: HashMap::new(),
        }
    }

    #[tokio::test]
    async fn test_get_groups_lists_registered_global_once_in_profile_order() {
        let names = ["Zulu", PROXY_GLOBAL, "Alpha"];
        let groups = names
            .into_iter()
            .map(|name| {
                OutboundGroupProtocol::Select(OutboundGroupSelect {
                    name: name.to_owned(),
                    proxies: Some(vec![PROXY_DIRECT.to_owned()]),
                    ..Default::default()
                })
            })
            .collect();
        let mgr = OutboundManager::new(OutboundManagerOptions {
            plain_outbounds: vec![Arc::new(direct::Handler::new(PROXY_DIRECT))],
            groups,
            proxy_names: names.map(str::to_owned).into(),
            ..options()
        })
        .await
        .unwrap();

        let listed = mgr.get_groups().await;
        assert_eq!(
            listed.iter().map(|group| group.name()).collect::<Vec<_>>(),
            ["Zulu", "Alpha", PROXY_GLOBAL]
        );
        let global = mgr.get_outbound(PROXY_GLOBAL).await.unwrap();
        assert!(Arc::ptr_eq(listed.last().unwrap(), &global));
    }

    /// WebSocket without its options cannot be built.
    #[test]
    fn a_proxy_that_cannot_be_built_rejects_its_traffic() -> anyhow::Result<()> {
        let bad: HashMap<String, serde_yaml::Value> = serde_yaml::from_str(
            "{name: bad, type: trojan, server: a.test, port: 1, password: p, \
             network: ws}",
        )?;
        let handlers = OutboundManager::load_plain_outbounds(
            vec![OutboundProxyProtocol::try_from(bad)?],
            std::path::Path::new("."),
            &Default::default(),
        );
        assert_eq!(handlers.len(), 1);
        assert_eq!(handlers[0].name(), "bad");
        assert_eq!(handlers[0].proto().to_string(), "Reject");
        Ok(())
    }

    #[tokio::test]
    async fn connections_name_every_proxy_they_go_through() -> anyhow::Result<()> {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = server.local_addr()?;
        let exit: HashMap<String, serde_yaml::Value> =
            serde_yaml::from_str(&format!(
                "{{name: exit, type: vless, server: 127.0.0.1, port: {}, uuid: \
                 b831381d-6324-4d53-ad4f-8cda48b30811, udp: true, dialer-proxy: \
                 hops}}",
                address.port()
            ))?;
        let mut plain_outbounds = OutboundManager::load_plain_outbounds(
            vec![OutboundProxyProtocol::try_from(exit)?],
            std::path::Path::new("."),
            &Default::default(),
        );
        for name in [PROXY_DIRECT, "a", "b"] {
            plain_outbounds.push(Arc::new(direct::Handler::new(name)));
        }
        let mgr = OutboundManager::new(OutboundManagerOptions {
            plain_outbounds,
            groups: serde_yaml::from_str(
                "[{name: hops, type: select, proxies: [a]}, {name: auto, type: \
                 select, proxies: [exit]}, {name: chain, type: relay, proxies: [a, \
                 b]}, {name: nested, type: relay, proxies: [a, hops, b]}]",
            )?,
            ..options()
        })
        .await?;

        let sess = Session {
            destination: address.into(),
            ..Default::default()
        };
        for (group, expected) in [
            ("auto", vec!["exit", "a", "hops", "auto"]),
            ("chain", vec!["b", "a", "chain"]),
            ("nested", vec!["b", "a", "hops", "a", "nested"]),
        ] {
            let group = mgr
                .get_outbound(group)
                .await
                .ok_or_else(|| anyhow::anyhow!("no group {group}"))?;
            let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
            let stream = group.connect_stream(&sess, resolver.clone()).await?;
            assert_eq!(stream.chain, expected);
            let datagram = group.connect_datagram(&sess, resolver).await?;
            assert_eq!(datagram.chain, expected);
        }
        Ok(())
    }

    #[tokio::test]
    async fn refreshed_proxies_never_skip_their_dialer() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = server.local_addr()?.port();
        let node = |name: &str, dialer: &str| {
            format!(
                "  - {{name: {name}, type: socks5, server: 127.0.0.1, port: \
                 {port}, dialer-proxy: {dialer}}}\n"
            )
        };
        let provider = |name: &str, content: String| -> anyhow::Result<_> {
            let path = dir.path().join(name);
            std::fs::write(&path, content)?;
            let definition = serde_yaml::from_str(&format!(
                "{{name: {name}, type: file, path: '{}', health-check: {{enable: \
                 false}}}}",
                path.display()
            ))?;
            Ok((name.to_owned(), definition))
        };
        let mgr = OutboundManager::new(OutboundManagerOptions {
            plain_outbounds: vec![Arc::new(direct::Handler::new(PROXY_DIRECT))],
            proxy_providers: HashMap::from([
                provider("hops", "proxies: [{name: hop, type: direct}]".into())?,
                provider(
                    "nodes",
                    format!(
                        "proxies:\n  - {{name: removed, type: direct}}\n{}{}",
                        node("old", "hop"),
                        node("broken", "missing")
                    ),
                )?,
            ]),
            cwd: dir.path().to_string_lossy().into_owned(),
            ..options()
        })
        .await?;

        std::fs::write(
            dir.path().join("nodes"),
            format!(
                "proxies:\n{}{}{}{}{}{}",
                node("found", "hop"),
                node("lost", "removed"),
                // Its dialer can't connect either.
                node("nested", "lost"),
                node("looped", "looped"),
                node("ping", "pong"),
                node("pong", "ping")
            ),
        )?;
        let nodes = mgr
            .get_proxy_provider("nodes")
            .ok_or_else(|| anyhow::anyhow!("no provider"))?;
        nodes.update().await?;

        let sess = Session::default();
        let dialled = async || {
            let mut names = vec![];
            for proxy in nodes.proxies().await {
                let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
                tokio::select! {
                    _ = server.accept() => names.push(proxy.name().to_owned()),
                    result = proxy.connect_stream(&sess, resolver) => {
                        assert!(result.is_err());
                    }
                }
            }
            names
        };
        assert_eq!(dialled().await, ["found"]);

        // Only the provider of the dialer changes.
        std::fs::write(
            dir.path().join("hops"),
            "proxies: [{name: other, type: direct}]",
        )?;
        mgr.get_proxy_provider("hops")
            .ok_or_else(|| anyhow::anyhow!("no provider"))?
            .update()
            .await?;
        assert!(dialled().await.is_empty());
        Ok(())
    }

    /// The provider of a group's own `proxies` used to replace the configured
    /// one, whose proxies then disappeared.
    #[tokio::test]
    async fn group_with_proxies_cannot_take_the_name_of_a_provider()
    -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("nodes.yaml");
        std::fs::write(&path, "proxies: [{name: node, type: direct}]")?;
        let names = |x: &[&str]| x.iter().map(|x| x.to_string()).collect();
        let load = async |proxies: &[&str], uses: &[&str]| {
            let definition = serde_yaml::from_str(&format!(
                "{{name: same, type: file, path: '{}', health-check: {{enable: \
                 false}}}}",
                path.display()
            ))?;
            let mgr = OutboundManager::new(OutboundManagerOptions {
                plain_outbounds: vec![Arc::new(direct::Handler::new(PROXY_DIRECT))],
                proxy_providers: HashMap::from([("same".to_owned(), definition)]),
                groups: vec![OutboundGroupProtocol::Select(OutboundGroupSelect {
                    name: "same".to_owned(),
                    proxies: Some(names(proxies)),
                    use_provider: Some(names(uses)),
                    ..Default::default()
                })],
                cwd: dir.path().to_string_lossy().into_owned(),
                ..options()
            })
            .await?;
            anyhow::Ok(mgr.get_outbound("node").await.is_some())
        };

        assert!(load(&[], &["same"]).await?);
        for uses in [&["same"][..], &[]] {
            let error = load(&[PROXY_DIRECT], uses).await;
            assert!(error.is_err_and(|e| e.to_string().contains("`same`")));
        }
        Ok(())
    }

    /// Alone and as the last hop of a relay.
    #[tokio::test]
    async fn every_group_connects_through_its_proxy() -> anyhow::Result<()> {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let sess = Session {
            destination: server.local_addr()?.into(),
            ..Default::default()
        };
        for (kind, relays_udp) in [
            ("select", true),
            ("url-test", true),
            ("fallback", false),
            ("load-balance", false),
            ("smart", false),
        ] {
            let mgr = OutboundManager::new(OutboundManagerOptions {
                plain_outbounds: [PROXY_DIRECT, "a", "b"]
                    .map(|name| Arc::new(direct::Handler::new(name)) as _)
                    .into(),
                groups: serde_yaml::from_str(&format!(
                    "[{{name: group, type: {kind}, proxies: [b], url:                      'http://a.test', interval: 0, icon: pic}}, {{name: relay,                      type: relay, proxies: [a, group]}}]"
                ))?,
                ..options()
            })
            .await?;
            for (name, udp, expected) in [
                ("group", true, vec!["b", "group"]),
                ("relay", relays_udp, vec!["b", "group", "a", "relay"]),
            ] {
                let group = mgr
                    .get_outbound(name)
                    .await
                    .ok_or_else(|| anyhow::anyhow!("no group {name}"))?;
                let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
                let stream = group.connect_stream(&sess, resolver.clone()).await?;
                assert_eq!(stream.chain, expected, "{kind}");
                assert_eq!(group.support_udp().await, udp, "{kind}");
                let datagram = group.connect_datagram(&sess, resolver).await;
                assert_eq!(datagram.is_ok(), udp, "{kind}");
                if let Ok(datagram) = datagram {
                    assert_eq!(datagram.chain, expected, "{kind}");
                }
            }
            let all = serde_json::to_value(mgr.get_proxies().await)?;
            assert_eq!(all["group"]["icon"], "pic");
            assert_eq!(all["group"]["testUrl"], "http://a.test");
            assert_eq!(all["group"]["all"], serde_json::json!(["b"]));
        }
        Ok(())
    }

    /// The built-in provider of that name used to replace it.
    #[tokio::test]
    async fn provider_named_default_is_kept() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("nodes.yaml");
        std::fs::write(&path, "proxies: [{name: node, type: direct}]")?;
        let definition = serde_yaml::from_str(&format!(
            "{{type: file, path: '{}', health-check: {{enable: false}}}}",
            path.display()
        ))?;
        let mgr = OutboundManager::new(OutboundManagerOptions {
            plain_outbounds: vec![Arc::new(direct::Handler::new(PROXY_DIRECT))],
            proxy_providers: HashMap::from([(
                RESERVED_PROVIDER_NAME.to_owned(),
                definition,
            )]),
            groups: vec![OutboundGroupProtocol::Select(OutboundGroupSelect {
                name: "group".to_owned(),
                use_provider: Some(vec![RESERVED_PROVIDER_NAME.to_owned()]),
                ..Default::default()
            })],
            cwd: dir.path().to_string_lossy().into_owned(),
            ..options()
        })
        .await?;

        assert!(mgr.get_outbound("node").await.is_some());
        let provider = mgr.get_proxy_provider(RESERVED_PROVIDER_NAME);
        assert!(provider.is_some_and(|provider| matches!(
            provider.vehicle_type(),
            ProviderVehicleType::File
        )));
        let groups = mgr.get_groups().await;
        let names: Vec<_> = groups.iter().map(|group| group.name()).collect();
        assert_eq!(names, ["group", PROXY_GLOBAL]);

        // The proxies of a group with this name are not a configured provider.
        let mgr = OutboundManager::new(OutboundManagerOptions {
            plain_outbounds: [PROXY_DIRECT, "node"]
                .map(|name| Arc::new(direct::Handler::new(name)) as _)
                .into(),
            groups: vec![OutboundGroupProtocol::Select(OutboundGroupSelect {
                name: RESERVED_PROVIDER_NAME.to_owned(),
                proxies: Some(vec![PROXY_DIRECT.to_owned()]),
                ..Default::default()
            })],
            ..options()
        })
        .await?;
        let provider = mgr
            .get_proxy_provider(RESERVED_PROVIDER_NAME)
            .ok_or_else(|| anyhow::anyhow!("no default provider"))?;
        let listed = provider.proxies().await;
        assert!(listed.iter().any(|proxy| proxy.name() == "node"));
        Ok(())
    }

    /// A proxy provider whose first load fails must not fail the config. Its
    /// proxies, and the stored selection, appear once a retry succeeds.
    #[tokio::test(start_paused = true)]
    async fn failed_proxy_provider_is_kept_and_retried() {
        let cwd = tempfile::tempdir().unwrap();
        // Missing directory: the file can't be watched, only retried.
        let path = cwd.path().join("sub/provider.yaml");
        let cache_store = ThreadSafeCacheFile::new(
            cwd.path().join("cache.db").to_str().unwrap(),
            true,
        );
        cache_store.set_selected("group", "b").await;
        cache_store.set_selected("auto", "b").await;
        let mgr = OutboundManager::new(OutboundManagerOptions {
            plain_outbounds: vec![Arc::new(direct::Handler::new(PROXY_DIRECT))],
            groups: vec![
                OutboundGroupProtocol::Select(OutboundGroupSelect {
                    name: "group".to_owned(),
                    proxies: Some(vec![PROXY_DIRECT.to_owned()]),
                    use_provider: Some(vec!["late".to_owned()]),
                    ..Default::default()
                }),
                OutboundGroupProtocol::UrlTest(OutboundGroupUrlTest {
                    name: "auto".to_owned(),
                    proxies: Some(vec![PROXY_DIRECT.to_owned()]),
                    use_provider: Some(vec!["late".to_owned()]),
                    ..Default::default()
                }),
            ],
            proxy_providers: HashMap::from([(
                "late".to_owned(),
                OutboundProxyProviderDef::File(OutboundFileProvider {
                    name: "late".to_owned(),
                    path: path.to_str().unwrap().to_owned(),
                    interval: None,
                    health_check: Some(proxy::HealthCheck {
                        enable: Some(false),
                        url: None,
                        interval: None,
                        lazy: None,
                    }),
                }),
            )]),
            cache_store,
            cwd: cwd.path().to_str().unwrap().to_owned(),
            ..options()
        })
        .await
        .unwrap();
        let group = mgr.get_selector_control("group").unwrap();
        assert_eq!(group.current().await, "<none>");
        let auto_uses = async || {
            let auto = mgr.get_outbound("auto").await?;
            let proxy = auto.try_as_group_handler()?.get_active_proxy().await?;
            Some(proxy.name().to_owned())
        };
        assert_eq!(auto_uses().await.as_deref(), Some(PROXY_DIRECT));

        std::fs::create_dir(cwd.path().join("sub")).unwrap();
        std::fs::write(
            &path,
            "proxies:\n  - {name: a, type: socks5, server: localhost, port: 1}\n  \
             - {name: b, type: socks5, server: localhost, port: 2}\n",
        )
        .unwrap();
        for _ in 0..60 {
            if group.current().await == "b" {
                assert_eq!(auto_uses().await.as_deref(), Some("b"));
                return;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        panic!("the provider was not retried");
    }

    #[tokio::test]
    async fn test_group_healthcheck_url() {
        let mut node1 = MockDummyOutboundHandler::new();
        node1.expect_name().return_const("node-1".to_owned());
        let node1 = Arc::new(node1);
        let plain_outbounds: Vec<AnyOutboundHandler> = vec![node1];
        let groups = vec![
            OutboundGroupProtocol::UrlTest(OutboundGroupUrlTest {
                name: "url-test-grp".to_string(),
                proxies: Some(vec!["node-1".to_string()]),
                url: "http://custom-url.test/generate_204".to_string(),
                interval: 300,
                lazy: Some(true),
                ..Default::default()
            }),
            OutboundGroupProtocol::Fallback(OutboundGroupFallback {
                name: "fallback-grp".to_string(),
                proxies: Some(vec!["node-1".to_string()]),
                url: "http://fallback-url.test/generate_204".to_string(),
                interval: 300,
                lazy: Some(true),
                ..Default::default()
            }),
            OutboundGroupProtocol::Select(OutboundGroupSelect {
                name: "select-grp".to_string(),
                proxies: Some(vec!["node-1".to_string()]),
                url: None, // should default to DEFAULT_LATENCY_TEST_URL
                ..Default::default()
            }),
        ];

        let mgr = OutboundManager::new(OutboundManagerOptions {
            plain_outbounds,
            groups,
            proxy_names: vec!["node-1".to_string()],
            ..options()
        })
        .await
        .expect("build outbound manager");

        let urltest_provider = mgr
            .proxy_providers
            .get("url-test-grp")
            .expect("url-test provider");
        assert_eq!(
            urltest_provider.healthcheck_url(),
            Some("http://custom-url.test/generate_204")
        );

        let fallback_provider = mgr
            .proxy_providers
            .get("fallback-grp")
            .expect("fallback provider");
        assert_eq!(
            fallback_provider.healthcheck_url(),
            Some("http://fallback-url.test/generate_204")
        );

        let select_provider = mgr
            .proxy_providers
            .get("select-grp")
            .expect("select provider");
        assert_eq!(
            select_provider.healthcheck_url(),
            Some(DEFAULT_LATENCY_TEST_URL)
        );
    }

    #[tokio::test]
    async fn test_get_outbound_finds_provider_proxy() {
        let mut direct_node = MockDummyOutboundHandler::new();
        direct_node
            .expect_name()
            .return_const("direct-node".to_owned());
        let plain_outbounds: Vec<AnyOutboundHandler> = vec![Arc::new(direct_node)];

        let mut mgr = OutboundManager::new(OutboundManagerOptions {
            plain_outbounds,
            proxy_names: vec!["direct-node".to_string()],
            ..options()
        })
        .await
        .expect("build outbound manager");

        let mut mock_provider = MockDummyProxyProvider::new();
        mock_provider
            .expect_name()
            .return_const("sub-provider".to_owned());
        mock_provider.expect_proxies().returning(|| {
            let mut node = MockDummyOutboundHandler::new();
            node.expect_name().return_const("sub-node-1".to_owned());
            vec![Arc::new(node)]
        });

        mgr.proxy_providers
            .insert("sub-provider".to_string(), Arc::new(mock_provider));

        let found = mgr.get_outbound("sub-node-1").await;
        assert!(found.is_some());
        assert_eq!(found.unwrap().name(), "sub-node-1");

        let not_found = mgr.get_outbound("non-existent-node").await;
        assert!(not_found.is_none());
    }

    #[tokio::test]
    async fn provider_health_check_honors_enable() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("provider.yaml"),
            "proxies: [{name: a, type: socks5, server: 127.0.0.1, port: 1}]",
        )
        .unwrap();

        for enable in [true, false] {
            let proxy_health =
                ProxyHealth::for_test(Arc::new(MockClashResolver::new()));
            let provider = serde_yaml::from_str::<HashMap<String, _>>(&format!(
                "{{name: p, type: file, path: provider.yaml, health-check: \
                 {{enable: {enable}, interval: 300}}}}"
            ))
            .unwrap();
            let mut node = MockDummyOutboundHandler::new();
            node.expect_name().return_const("node".to_owned());
            let _manager = OutboundManager::new(OutboundManagerOptions {
                plain_outbounds: vec![Arc::new(node)],
                proxy_providers: HashMap::from([(
                    "p".to_owned(),
                    provider.try_into().unwrap(),
                )]),
                cwd: dir.path().to_str().unwrap().to_owned(),
                proxy_health: proxy_health.clone(),
                ..options()
            })
            .await
            .unwrap();

            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(proxy_health.check_round() > 0, enable);
        }
    }

    #[tokio::test]
    async fn test_select_group_rate_limit_wraps_handler_and_preserves_control()
    -> anyhow::Result<()> {
        use crate::{
            proxy::utils::rate_limiter::DEFAULT_THRESHOLD_BYTES,
            session::SocksAddr,
        };

        let mut node_a = MockDummyOutboundHandler::new();
        node_a.expect_name().return_const("node-a".to_owned());
        let mut node_b = MockDummyOutboundHandler::new();
        node_b.expect_name().return_const("node-b".to_owned());

        let outbounds: Vec<AnyOutboundHandler> =
            vec![Arc::new(node_a), Arc::new(node_b)];
        let groups = vec![OutboundGroupProtocol::Select(OutboundGroupSelect {
            name: "select.Youtube".to_owned(),
            proxies: Some(vec!["node-a".to_owned(), "node-b".to_owned()]),
            use_provider: None,
            udp: Some(true),
            url: None,
            icon: None,
        })];

        let mut rate_limits = HashMap::new();
        rate_limits.insert(
            "select.Youtube".to_owned(),
            ProxyRateLimitConfig {
                down_limit: 437_500,
                rate_limit_group: None,
                threshold: DEFAULT_THRESHOLD_BYTES,
                reject_quic: true,
            },
        );

        let resolver = Arc::new(MockClashResolver::new());
        let mgr = OutboundManager::new(OutboundManagerOptions {
            plain_outbounds: outbounds,
            groups,
            proxy_names: vec![
                "node-a".to_owned(),
                "node-b".to_owned(),
                "select.Youtube".to_owned(),
            ],
            dns_resolver: resolver.clone(),
            proxy_health: ProxyHealth::for_test(resolver.clone()),
            proxy_rate_limits: rate_limits,
            ..options()
        })
        .await?;

        let ctrl = mgr
            .get_selector_control("select.Youtube")
            .ok_or_else(|| anyhow::anyhow!("selector control missing"))?;
        assert_eq!(ctrl.current().await, "node-a");
        ctrl.select("node-b").await?;
        assert_eq!(ctrl.current().await, "node-b");

        let handler = mgr
            .get_outbound("select.Youtube")
            .await
            .ok_or_else(|| anyhow::anyhow!("select.Youtube handler missing"))?;
        assert!(handler.try_as_group_handler().is_some());

        let quic_sess = Session {
            destination: SocksAddr::Domain("rr1.googlevideo.com".into(), 443),
            ..Default::default()
        };
        let err = handler
            .connect_datagram(&quic_sess, resolver)
            .await
            .err()
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "UDP/443 must be rejected on rate-limited select group"
                )
            })?;
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        Ok(())
    }
}
