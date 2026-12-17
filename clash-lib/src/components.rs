#[cfg(feature = "tun")]
use crate::proxy::tun;
use crate::{
    ArcRunner, Error, Result,
    app::{
        dashboard,
        dispatcher::{Dispatcher, StatisticsManager},
        dns,
        dns::{SystemResolver, ThreadSafeDNSResolver, config::DNSListenAddr},
        geo_update::{Database, GeoDatabases},
        http_client::HttpClient,
        inbound::manager::InboundManager,
        net::{InterfaceSelection, OutboundInterface, SharedOutboundInterface},
        outbound::manager::{OutboundManager, OutboundManagerOptions},
        profile,
        remote_content_manager::ProxyHealth,
        router::Router,
    },
    common::auth,
    config,
    config::{
        InternalConfig, internal::proxy::OutboundProxy, listener::InboundProviderDef,
    },
    proxy,
    runner::Runner,
};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, OnceLock},
};
use tracing::{debug, info, warn};

enum Activation {
    // Providers must wait for the static listeners to start.
    Starting {
        cwd: String,
        providers: HashMap<String, InboundProviderDef>,
    },
    Ready,
    Stopped,
}

pub struct RuntimeComponents {
    geo_databases: GeoDatabases,
    pub(crate) geo_client: HttpClient,
    pub cache_store: profile::ThreadSafeCacheFile,
    pub dns_resolver: ThreadSafeDNSResolver,
    pub outbound_manager: Arc<OutboundManager>,
    pub router: Arc<Router>,
    pub dispatcher: Arc<Dispatcher>,
    pub statistics_manager: Arc<StatisticsManager>,

    #[cfg(feature = "tun")]
    pub(crate) tun_runner: tun::TunRunner,
    pub(crate) default_interface: SharedOutboundInterface,
    disable_keep_alive: bool,
    experimental: config::def::Experimental,
    pub dns_listener: ArcRunner,
    pub inbound_manager: Arc<InboundManager>,
    activation: std::sync::Mutex<Activation>,
    pub dns_listen: DNSListenAddr,
    pub dns_enabled: bool,
    /// Summary of the loaded config, for config and leak checks.
    pub config_facts: Arc<config::internal::facts::ConfigFacts>,
}

impl RuntimeComponents {
    pub(crate) fn is_ready(&self) -> bool {
        self.activation
            .lock()
            .is_ok_and(|state| matches!(*state, Activation::Ready))
    }

    pub(crate) async fn activate(&self) -> Result<()> {
        #[cfg(feature = "tun")]
        {
            let activation = self.tun_runner.start().await;
            self.stop_on_failed_activation(activation).await?;
        }
        self.apply_runtime_settings().await;
        self.start_listeners();
        Ok(())
    }

    pub(crate) async fn stop_on_failed_activation(
        &self,
        activation: Result<()>,
    ) -> Result<()> {
        if activation.is_err() {
            self.stop_listeners().await;
        }
        activation
    }

    /// Returns `false` when no GeoData source is configured, so nothing was
    /// updated.
    pub(crate) async fn update_geo(&self) -> anyhow::Result<bool> {
        if !self.geo_databases.is_configured() {
            return Ok(false);
        }
        self.geo_databases.update(&self.geo_client).await?;
        self.dns_resolver.clear_cache().await;
        Ok(true)
    }

    pub(crate) async fn apply_runtime_settings(&self) {
        use crate::proxy::anytls;
        proxy::utils::set_tcp_keepalive_disabled(self.disable_keep_alive);
        let settings = &self.experimental;
        self.statistics_manager
            .activate(&self.dns_resolver, settings.closed_flows_cap)
            .await;
        anytls::set_buffer_config(
            settings
                .anytls_duplex_buffer_size
                .unwrap_or(anytls::DEFAULT_DUPLEX_BUFFER_SIZE),
            settings
                .anytls_relay_buffer_size
                .unwrap_or(anytls::DEFAULT_RELAY_BUFFER_SIZE),
        );
        // Hold the handle while publishing, so a network watcher replacing the
        // interface meanwhile publishes after this, not before.
        let interface = self.default_interface.read().await;
        *self.dispatcher.default_interface().write().await = interface.clone();
    }

    pub(crate) fn start_listeners(&self) {
        let pending = {
            let Ok(mut state) = self.activation.lock() else {
                return;
            };
            if !matches!(*state, Activation::Starting { .. }) {
                return;
            }
            self.dns_listener.run_async();
            self.inbound_manager.run_async();
            std::mem::replace(&mut *state, Activation::Ready)
        };
        if let Activation::Starting { cwd, providers } = pending {
            let manager = self.inbound_manager.clone();
            let resolver = self.dns_resolver.clone();
            tokio::spawn(async move {
                // Listeners in the config come first: wait until they are up.
                if let Err(e) = manager.restart().await {
                    warn!("{e}");
                }
                manager
                    .load_inbound_providers(cwd, providers, resolver)
                    .await;
            });
        }
    }

    pub(crate) async fn stop_listeners(&self) {
        if let Ok(mut state) = self.activation.lock() {
            *state = Activation::Stopped;
        }
        self.dns_listener.shutdown();
        let _ = self.dns_listener.join().await;
        self.inbound_manager.shutdown();
        let _ = self.inbound_manager.join().await;
        // Health checks, provider refreshes and group persistence of a
        // replaced configuration would otherwise keep running.
        self.outbound_manager.stop();
        self.router.stop();
    }
}

fn tun_interface_selection(config: &InternalConfig) -> Result<InterfaceSelection> {
    Ok(match &config.general.interface {
        Some(interface) if cfg!(target_os = "freebsd") => {
            return Err(Error::InvalidConfig(format!(
                "explicit TUN outbound interface {interface} is unsupported on \
                 FreeBSD"
            )));
        }
        Some(interface) => InterfaceSelection::Explicit(interface.clone()),
        // A Network Extension's own traffic never enters its tunnel, and
        // guessing the interface there can pick cellular over Wi-Fi. An
        // OpenHarmony app keeps its process out with `protectProcessNet`.
        None if config.tun.auto_detect_interface == Some(false)
            || cfg!(any(
                target_os = "ios",
                target_os = "tvos",
                target_env = "ohos"
            )) =>
        {
            InterfaceSelection::Disabled
        }
        None => InterfaceSelection::Detect,
    })
}

fn resolve_interface_selection(
    selection: &InterfaceSelection,
) -> Result<Option<OutboundInterface>> {
    match selection {
        InterfaceSelection::Explicit(interface) => {
            Ok(Some(interface.resolve().ok_or_else(|| {
                Error::InvalidConfig(format!(
                    "outbound interface {interface} not found"
                ))
            })?))
        }
        selection => Ok(selection.resolve()),
    }
}

#[cfg(test)]
pub(crate) fn tun_outbound_interface(
    config: &InternalConfig,
) -> Result<Option<OutboundInterface>> {
    resolve_interface_selection(&tun_interface_selection(config)?)
}

pub(crate) async fn create_components(
    cwd: PathBuf,
    cache_name: &str,
    config: InternalConfig,
    active: Option<&RuntimeComponents>,
) -> Result<RuntimeComponents> {
    let config_facts = Arc::new(config::internal::facts::ConfigFacts::from(&config));
    let (selection, default_interface) = if config.tun.enable {
        let selection = tun_interface_selection(&config)?;
        let interface = resolve_interface_selection(&selection)?;
        (selection, interface)
    } else {
        // Without TUN, only a configured `interface-name` binds outbound
        // sockets; one that is missing leaves them unbound, as before.
        let interface = config.general.interface.as_ref().and_then(|interface| {
            let resolved = interface.resolve();
            if resolved.is_none() {
                warn!("outbound interface {interface} not found");
            }
            resolved
        });
        (InterfaceSelection::Disabled, interface)
    };
    #[cfg(not(feature = "tun"))]
    let _ = selection;
    let default_interface: SharedOutboundInterface =
        Arc::new(tokio::sync::RwLock::new(default_interface));

    let cancellation_token = tokio_util::sync::CancellationToken::new();

    debug!("initializing cache store");
    let cache_store = profile::ThreadSafeCacheFile::with_persistence(
        cwd.join(cache_name).as_path().to_str().unwrap(),
        profile::Persistence {
            selected: config.profile.store_selected,
            fake_ip: config.dns.store_fake_ip,
            smart_stats: config.profile.store_smart_stats,
        },
    );

    let system_resolver = Arc::new(
        SystemResolver::new(config.dns.ipv6)
            .map_err(|x| Error::DNSError(x.to_string()))?,
    );

    #[cfg(feature = "plugin")]
    let plugins = proxy::plugin::load(&config.plugins, &cwd).await?;
    #[cfg(not(feature = "plugin"))]
    let plugins = {
        if !config.plugins.is_empty() {
            warn!("plugins are configured but this build has no `plugin` feature");
        }
        proxy::Plugins::default()
    };

    debug!("initializing bootstrap outbounds");

    let plain_outbounds = OutboundManager::load_plain_outbounds(
        config
            .proxies
            .into_values()
            .filter_map(|x| match x {
                OutboundProxy::ProxyServer(s) => Some(s),
                _ => None,
            })
            .collect(),
        &cwd,
        &plugins,
    );

    // Create a shared outbound registry seeded with plain outbounds.
    // After OutboundManager is initialized it will be extended with all
    // handlers (plain + proxy groups + provider proxies), so DNS clients
    // and the HTTP client can use any of them for bootstrap traffic.
    let outbound_registry = Arc::new(tokio::sync::RwLock::new(
        plain_outbounds
            .iter()
            .map(|x| (x.name().to_string(), x.clone()))
            .collect(),
    ));

    let client = HttpClient::new(
        system_resolver.clone(),
        Some(outbound_registry.clone()),
        None,
    )
    .map_err(|x| Error::DNSError(x.to_string()))?;

    // Download the dashboard if both `external-ui` and `external-ui-url` are
    // configured and the directory is absent or empty. This is done here so
    // it can use the proxy-aware HTTP client (plain outbound handlers are
    // already loaded into the registry at this point).
    if let (Some(ui_path), Some(download_url)) = (
        &config.general.controller.external_ui,
        &config.general.controller.external_ui_download_url,
    ) {
        let dir = cwd.join(ui_path);
        let url = download_url.clone();
        dashboard::download_dashboard(dir, &url, &client)
            .await
            .unwrap_or_else(|e| warn!("dashboard download failed: {}", e));
    }

    debug!("initializing dns resolver");
    // Clone the dns.listen for the DNS Server later before we consume the
    // config TODO: we should separate the DNS resolver and DNS server
    // config here
    let dns_listen = config.dns.listen.clone();
    let dns_enable = config.dns.enable;
    let dns_rule_sets = config.dns.rule_sets.clone();

    let pending_country_mmdb: Option<dns::PendingMmdb> = config
        .general
        .mmdb
        .as_ref()
        .map(|_| Arc::new(OnceLock::new()));

    // When `dns.respect-rules` is true, share a `RuleDispatch` between the
    // resolver and the (later-built) router + outbound manager. The DNS
    // runtime provider consults the OnceLocks at dial time and falls back to
    // DIRECT until they are populated.
    let rule_dispatch: Option<Arc<dns::RuleDispatch>> = if config.dns.respect_rules {
        Some(dns::RuleDispatch::new())
    } else {
        None
    };

    let dns_resolver = dns::resolver::new(
        config.dns,
        Some(cache_store.clone()),
        pending_country_mmdb.clone(),
        outbound_registry.clone(),
        rule_dispatch.clone(),
        Some(default_interface.clone()),
    )
    .await;

    debug!("initializing outbound manager");
    let groups = config
        .proxy_groups
        .into_values()
        .filter_map(|x| match x {
            OutboundProxy::ProxyGroup(g) => Some(g),
            _ => None,
        })
        .collect();
    let proxy_health = ProxyHealth::new(
        dns_resolver.clone(),
        config.general.routing_mark,
        config.general.unified_delay,
        default_interface.clone(),
    );
    // An error from here on ends the background tasks that already run.
    let stop_on_error = proxy_health.shutdown_token().clone().drop_guard();
    let outbound_manager = Arc::new(
        OutboundManager::new(OutboundManagerOptions {
            plain_outbounds,
            groups,
            proxy_providers: config.proxy_providers,
            proxy_names: config.proxy_names,
            dns_resolver: dns_resolver.clone(),
            cache_store: cache_store.clone(),
            cwd: cwd.to_string_lossy().to_string(),
            proxy_health,
            outbound_registry,
            plugins,
            proxy_rate_limits: config.proxy_rate_limits,
        })
        .await?,
    );

    if let Some(rd) = &rule_dispatch
        && rd
            .outbound_manager
            .set(Arc::downgrade(&outbound_manager))
            .is_err()
    {
        warn!(
            "RuleDispatch outbound_manager OnceLock was already set — this is \
             unexpected and indicates a double-initialization bug"
        );
    }

    // The new router needs the databases to compile its rules. During a
    // reload the current dispatcher remains available for these downloads.
    let geo_client =
        |dispatcher| client.for_geodata(outbound_manager.clone(), dispatcher);
    let geo_databases = GeoDatabases::load(
        &cwd,
        &config.general,
        &geo_client(active.map(|x| x.dispatcher.clone())),
    )
    .await?;
    let country_mmdb = geo_databases.mmdb(Database::Country);
    if let (Some(pending), Some(mmdb)) = (pending_country_mmdb, &country_mmdb) {
        let _ = pending.set(mmdb.clone());
        // Earlier answers were accepted without GEOIP.
        dns_resolver.clear_cache().await;
    }

    debug!("initializing router");
    // Rule providers compile GeoSite groups whenever they refresh.
    let keep_sites = !config.rule_providers.is_empty();
    let router = Router::new(
        config.rules,
        config.rule_providers,
        dns_resolver.clone(),
        country_mmdb,
        geo_databases.mmdb(Database::Asn),
        geo_databases.sites(),
        cwd.to_string_lossy().to_string(),
    )?;
    let router = Arc::new(router);
    dns_rule_sets.bind(router.get_rule_providers());
    // Some providers may have loaded before they were bound.
    for name in router.get_rule_providers().keys() {
        dns_resolver.rule_set_loaded(name).await;
    }
    if !keep_sites {
        geo_databases.release_sites();
    }

    if let Some(rd) = &rule_dispatch
        && rd.router.set(Arc::downgrade(&router)).is_err()
    {
        warn!(
            "RuleDispatch router OnceLock was already set — this is unexpected and \
             indicates a double-initialization bug"
        );
    }

    // Connections outlive a reload, so their statistics and the interface they
    // dial from must too.
    let (statistics_manager, dispatch_interface) = match active {
        Some(active) => (
            active.statistics_manager.clone(),
            active.dispatcher.default_interface().clone(),
        ),
        None => {
            // The API can dial before activation.
            let interface = default_interface.read().await.clone();
            (
                StatisticsManager::new(),
                Arc::new(tokio::sync::RwLock::new(interface)),
            )
        }
    };

    debug!("initializing dispatcher");
    let dispatcher = Arc::new(Dispatcher::new(
        outbound_manager.clone(),
        router.clone(),
        dns_resolver.clone(),
        config.general.mode,
        statistics_manager.clone(),
        config.experimental.as_ref().and_then(|e| e.tcp_buffer_size),
        dispatch_interface,
    ));

    debug!("initializing authenticator");
    let authenticator = Arc::new(auth::PlainAuthenticator::new(config.users));

    debug!("initializing inbound manager");
    let inbound_manager = Arc::new(
        InboundManager::new(
            dispatcher.clone(),
            authenticator,
            config.listeners,
            config.general.allow_lan,
            Some(cancellation_token.child_token()),
            Some(dns_resolver.clone()),
        )
        .await,
    );

    #[cfg(feature = "tun")]
    debug!("initializing tun runner");
    #[cfg(feature = "tun")]
    let tun_runner = tun::TunRunner::new(
        config.tun,
        default_interface.clone(),
        selection,
        dispatcher.clone(),
        dns_resolver.clone(),
    );

    debug!("initializing dns listener");
    let dns_listener: ArcRunner = Arc::new(dns::DnsRunner::new(
        dns_enable,
        dns_listen.clone(),
        dns_resolver.clone(),
        &cwd,
        Some(cancellation_token.child_token()),
    ));

    stop_on_error.disarm();
    info!("all components initialized");
    Ok(RuntimeComponents {
        default_interface,
        disable_keep_alive: config.general.disable_keep_alive,
        geo_databases,
        geo_client: geo_client(Some(dispatcher.clone())),
        cache_store,
        dns_resolver,
        outbound_manager,
        router,
        dispatcher,
        statistics_manager,
        inbound_manager,
        activation: std::sync::Mutex::new(Activation::Starting {
            cwd: cwd.to_string_lossy().to_string(),
            providers: config.inbound_providers,
        }),
        #[cfg(feature = "tun")]
        tun_runner,
        experimental: config.experimental.unwrap_or_default(),
        dns_listener,
        dns_listen,
        dns_enabled: dns_enable,
        config_facts,
    })
}
