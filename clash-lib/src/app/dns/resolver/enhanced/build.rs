use super::{EnhancedResolver, FallbackCooldownState, Policy, ResponseCacheState};
use crate::{
    app::{net::SharedOutboundInterface, profile::ThreadSafeCacheFile},
    common::{domain_name::normalize_domain, trie},
    config::def::DNSMode,
    dns::{
        Config, RuleDispatch, ThreadSafeDNSClient,
        config::PolicyMatcher,
        fakeip::{FakeDns, FileStore, InMemStore, Pool, Store},
        filters::PendingMmdb,
        helper::make_clients,
    },
};
use std::{
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};
use tokio::sync::RwLock;
use tracing::{debug, warn};

impl EnhancedResolver {
    /// Only asks `main`: no policies, cache or fake IPs.
    pub(super) fn with_main(main: Vec<ThreadSafeDNSClient>) -> Self {
        Self {
            pending_lookups: Default::default(),
            ipv6: Default::default(),
            hosts: None,
            main,
            fallback: None,
            fallback_cooldown: std::sync::Mutex::new(
                FallbackCooldownState::default(),
            ),
            rule_dispatch: None,
            fallback_filter: Default::default(),
            mmdb: None,
            lru_cache: None,
            policy: vec![],
            rule_sets: Default::default(),

            proxy_resolver: None,
            proxy_server_domains: None,

            fake_dns: None,

            reverse_lookup_cache: None,
            bootstrap: None,
        }
    }

    /// For testing purpose
    #[cfg(test)]
    pub async fn new_default() -> Self {
        use std::net::Ipv4Addr;

        use crate::app::dns::dns_client::DNSNetMode;

        use crate::app::dns::config::NameServer;

        Self::with_main(
            make_clients(
                vec![NameServer {
                    net: DNSNetMode::Udp,
                    host: url::Host::Ipv4(Ipv4Addr::from_octets([8, 8, 8, 8])),
                    port: 53,
                    interface: None,
                    proxy: None,
                }],
                None,
                std::sync::Arc::new(tokio::sync::RwLock::new(
                    std::collections::HashMap::new(),
                )),
                None,
                None,
                None,
                None,
            )
            .await,
        )
    }

    pub(crate) async fn new(
        cfg: Config,
        store: ThreadSafeCacheFile,
        mmdb: Option<PendingMmdb>,
        outbounds: crate::proxy::utils::OutboundHandlerRegistry,
        rule_dispatch: Option<Arc<RuleDispatch>>,
        interface: Option<SharedOutboundInterface>,
    ) -> Self {
        let edns_client_subnet = cfg.edns_client_subnet.clone();
        let hosts = cfg.hosts.map(Arc::new);

        let default_resolver = Arc::new(Self {
            hosts: hosts.clone(),
            ..Self::with_main(
                make_clients(
                    cfg.default_nameserver.clone(),
                    None,
                    Arc::new(RwLock::new(std::collections::HashMap::new())),
                    edns_client_subnet.clone(),
                    cfg.fw_mark,
                    // default-nameserver is the bootstrap path used to resolve
                    // DoH/DoT hostnames: it MUST NOT go through the rules.
                    None,
                    interface.clone(),
                )
                .await,
            )
        });

        let ipv6 = Arc::new(AtomicBool::new(cfg.ipv6));
        let proxy_resolver =
            if let Some(proxy_resolver) = cfg.proxy_server_nameserver {
                let clients = make_clients(
                    proxy_resolver,
                    Some(default_resolver.clone()),
                    Arc::new(RwLock::new(std::collections::HashMap::new())),
                    edns_client_subnet.clone(),
                    cfg.fw_mark,
                    // proxy-server-nameserver resolves the proxies themselves;
                    // routing it through rules would create a bootstrap cycle.
                    None,
                    interface.clone(),
                )
                .await;
                if clients.is_empty() {
                    warn!(
                        "no usable proxy-server-nameserver clients were \
                         initialized; proxy server domain resolution will fall \
                         back to the main nameservers"
                    );
                    None
                } else {
                    Some(Arc::new(Self {
                        ipv6: ipv6.clone(),
                        hosts: hosts.clone(),
                        lru_cache: Some(std::sync::RwLock::new(
                            ResponseCacheState::new(1024),
                        )),
                        ..Self::with_main(clients)
                    }))
                }
            } else {
                None
            };

        // Only plain outbounds are available before the manager finishes
        // initialization.
        let plain_outbounds = outbounds.read().await;
        let proxy_server_domains = plain_outbounds
            .values()
            .filter_map(|x| x.server_name())
            .collect::<Vec<_>>();

        let proxy_server_domains_trie = if !proxy_server_domains.is_empty() {
            let mut domains = trie::StringTrie::new();
            for server in proxy_server_domains {
                domains.insert(&normalize_domain(server), Arc::new(true));
                debug!("added proxy server domain: {}", server);
            }
            Some(domains)
        } else {
            None
        };

        if mmdb.is_none() && cfg.fallback_filter.uses_geoip() {
            warn!(
                "dns.fallback-filter: GEOIP rules never match because `mmdb` is \
                 not set"
            );
        }

        let mut policy = Vec::new();
        for entry in &cfg.nameserver_policy {
            let clients = make_clients(
                entry.nameservers.clone(),
                Some(default_resolver.clone()),
                outbounds.clone(),
                edns_client_subnet.clone(),
                cfg.fw_mark,
                rule_dispatch.clone(),
                interface.clone(),
            )
            .await;
            match &entry.matcher {
                PolicyMatcher::RuleSets(names) => {
                    policy.push(Policy::RuleSets(names.clone(), clients));
                }
                PolicyMatcher::Domains(domains) => {
                    if !matches!(policy.last(), Some(Policy::Domains(_))) {
                        policy.push(Policy::Domains(trie::StringTrie::new()));
                    }
                    let Some(Policy::Domains(trie)) = policy.last_mut() else {
                        unreachable!()
                    };
                    let clients = Arc::new(clients);
                    for domain in domains {
                        trie.insert(domain, clients.clone());
                    }
                }
            }
        }

        Self {
            pending_lookups: Default::default(),
            ipv6,
            main: make_clients(
                cfg.nameserver.clone(),
                Some(default_resolver.clone()),
                outbounds.clone(),
                edns_client_subnet.clone(),
                cfg.fw_mark,
                rule_dispatch.clone(),
                interface.clone(),
            )
            .await,
            hosts,
            fallback: if !cfg.fallback.is_empty() {
                Some(
                    make_clients(
                        cfg.fallback.clone(),
                        Some(default_resolver.clone()),
                        outbounds.clone(),
                        edns_client_subnet.clone(),
                        cfg.fw_mark,
                        rule_dispatch.clone(),
                        interface.clone(),
                    )
                    .await,
                )
            } else {
                None
            },
            fallback_cooldown: std::sync::Mutex::new(
                FallbackCooldownState::default(),
            ),
            rule_dispatch,
            fallback_filter: cfg.fallback_filter,
            mmdb,
            lru_cache: Some(std::sync::RwLock::new(ResponseCacheState::new(1024))),
            policy,
            rule_sets: cfg.rule_sets.clone(),
            fake_dns: match cfg.enhance_mode {
                DNSMode::FakeIp => {
                    let build_pool = |net: ipnet::IpNet| {
                        let cache: Box<dyn Store> = if cfg.store_fake_ip {
                            Box::new(FileStore::new(
                                store.clone(),
                                net.network().is_ipv6(),
                            ))
                        } else {
                            Box::new(InMemStore::new(InMemStore::size_for(net)))
                        };
                        Pool::new(net, cache).with_reserved(&cfg.tun_reserved_ips)
                    };
                    let mut skipped = trie::StringTrie::new();
                    for host in &cfg.fake_ip_filter {
                        skipped.insert(&normalize_domain(host), Arc::new(true));
                    }
                    Some(FakeDns {
                        ipv4: cfg
                            .fake_ip_range
                            .0
                            .and_then(|net| build_pool(net.into())),
                        // The TUN may have no IPv6 address if IPv6 is only
                        // enabled at runtime.
                        ipv6: cfg
                            .fake_ip_range6
                            .0
                            .filter(|_| cfg.ipv6)
                            .and_then(|net| build_pool(net.into())),
                        skipped_hostnames: skipped,
                        skipped_rule_sets: cfg.fake_ip_filter_rule_sets,
                        rule_sets: cfg.rule_sets,
                    })
                }
                DNSMode::RedirHost => {
                    warn!(
                        "dns redir-host is not supported and will not do anything"
                    );
                    None
                }
                _ => None,
            },

            proxy_resolver,
            proxy_server_domains: proxy_server_domains_trie,

            reverse_lookup_cache: Some(Arc::new(RwLock::new(
                lru_time_cache::LruCache::with_expiry_duration_and_capacity(
                    Duration::from_secs(3), /* should be shorter than TTL so
                                             * client won't be connecting to a
                                             * different server after the ip is
                                             * reverse mapped to hostname and
                                             * being resolved again */
                    1024,
                ),
            ))),
            bootstrap: Some(default_resolver),
        }
    }
}
