use crate::{
    Error,
    app::dns::helper::{build_dns_response_message, is_server_failure},
    common::{domain_name::normalize_domain, singleflight::SingleFlight, trie},
    dns::{
        ClashResolver, ResolverKind, RuleDispatch, RuleSets, ThreadSafeDNSClient,
        ThreadSafeDNSResolver,
        fakeip::FakeDns,
        filters::{Decision, FallbackFilter, PendingMmdb},
        parse_ip_literal,
    },
};
use anyhow::anyhow;
use async_trait::async_trait;
use futures::{FutureExt, StreamExt};
use hickory_proto::{op, rr};
use rand::seq::IteratorRandom;
use std::{
    net,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};
use tokio::sync::RwLock;
use tracing::{debug, error, instrument, trace, warn};

mod build;

/// Cap waiting for `fallback` once `main` answered so blocked foreign
/// resolvers don't stall connection routing for the full client timeout.
const FALLBACK_QUERY_TIMEOUT: Duration = Duration::from_secs(2);
const FALLBACK_BASE_COOLDOWN: Duration = Duration::from_secs(30);
const FALLBACK_MAX_COOLDOWN: Duration = Duration::from_secs(300);
/// Short TTL for degraded main answers when fallback is unreachable, avoiding
/// pinning a potentially polluted IP in `lru_cache` for its full upstream TTL.
const DEGRADED_MAIN_ANSWER_MAX_TTL: u32 = 60;

#[derive(Default)]
struct FallbackCooldownState {
    until: Option<Instant>,
    consecutive_failures: u32,
}

struct ResponseCacheState {
    entries: hickory_resolver::ResponseCache,
    capacity: u64,
    generation: u64,
}

impl ResponseCacheState {
    fn new(capacity: u64) -> Self {
        Self {
            entries: hickory_resolver::ResponseCache::new(
                capacity,
                Default::default(),
            ),
            capacity,
            generation: 0,
        }
    }
}

type LookupResult =
    Result<Vec<net::IpAddr>, Arc<dyn std::error::Error + Send + Sync>>;

enum Policy {
    /// Adjacent domain entries share a trie, so the most specific one applies.
    Domains(trie::StringTrie<Vec<ThreadSafeDNSClient>>),
    RuleSets(Vec<String>, Vec<ThreadSafeDNSClient>),
}

fn pick_v4(ips: &[net::IpAddr]) -> Option<net::Ipv4Addr> {
    ips.iter()
        .filter_map(|ip| match ip {
            net::IpAddr::V4(ip) => Some(*ip),
            net::IpAddr::V6(_) => None,
        })
        .choose(&mut rand::rng())
}

fn pick_v6(ips: &[net::IpAddr]) -> Option<net::Ipv6Addr> {
    ips.iter()
        .filter_map(|ip| match ip {
            net::IpAddr::V6(ip) => Some(*ip),
            net::IpAddr::V4(_) => None,
        })
        .choose(&mut rand::rng())
}

pub struct EnhancedResolver {
    ipv6: Arc<AtomicBool>,
    /// Shared with `proxy_resolver`
    hosts: Option<Arc<trie::StringTrie<Vec<net::IpAddr>>>>,
    main: Vec<ThreadSafeDNSClient>,
    pending_lookups: SingleFlight<op::Query, LookupResult>,

    fallback: Option<Vec<ThreadSafeDNSClient>>,
    fallback_cooldown: std::sync::Mutex<FallbackCooldownState>,
    rule_dispatch: Option<Arc<RuleDispatch>>,
    fallback_filter: FallbackFilter,
    mmdb: Option<PendingMmdb>,

    lru_cache: Option<std::sync::RwLock<ResponseCacheState>>,
    /// In config order; the first match applies.
    policy: Vec<Policy>,
    rule_sets: RuleSets,

    /// Asks `proxy-server-nameserver`.
    proxy_resolver: Option<Arc<EnhancedResolver>>,
    /// Upstream proxy names must bypass fake-IP resolution.
    proxy_server_domains: Option<trie::StringTrie<bool>>,

    fake_dns: Option<FakeDns>,

    reverse_lookup_cache:
        Option<Arc<RwLock<lru_time_cache::LruCache<net::IpAddr, String>>>>,

    /// Resolves the hostnames of encrypted nameservers.
    bootstrap: Option<Arc<EnhancedResolver>>,
}

impl EnhancedResolver {
    #[instrument(skip(message), level = "trace")]
    pub async fn batch_exchange(
        clients: &Vec<ThreadSafeDNSClient>,
        message: &op::Message,
    ) -> anyhow::Result<op::Message> {
        if clients.is_empty() {
            return Err(Error::DNSError(
                "no DNS clients available for query".into(),
            )
            .into());
        }
        let mut queries: futures::stream::FuturesUnordered<_> = clients
            .iter()
            .map(|c| async move { (c, c.exchange(message).await) })
            .collect();

        // The first usable answer wins. A server-failure reply (SERVFAIL,
        // REFUSED) counts as a failure so another upstream's answer can still
        // be used; if every upstream fails, the last such reply is returned
        // (so the client sees the real rcode), else the last transport error.
        let race = async move {
            let mut failed_reply = None;
            let mut last_err = None;
            while let Some((c, res)) = queries.next().await {
                match res {
                    Ok(msg) if is_server_failure(&msg) => {
                        debug!(
                            client = c.id(),
                            rcode = ?msg.metadata.response_code,
                            "upstream returned a server failure"
                        );
                        failed_reply = Some(msg);
                    }
                    Ok(msg) => return Ok(msg),
                    Err(e) => {
                        error!(client = c.id(), err = ?e, "resolve error");
                        last_err = Some(e);
                    }
                }
            }
            match (failed_reply, last_err) {
                (Some(msg), _) => Ok(msg),
                (None, Some(e)) => Err(e),
                (None, None) => {
                    Err(Error::DNSError("no DNS response".into()).into())
                }
            }
        };

        let timeout = tokio::time::sleep(Duration::from_secs(10));

        tokio::select! {
            result = race => result,
            _ = timeout => Err(Error::DNSError("DNS query timeout".into()).into())
        }
    }

    /// guaranteed to return at least 1 IP address when Ok
    async fn lookup_ip(
        &self,
        host: &str,
        record_type: rr::RecordType,
    ) -> anyhow::Result<Vec<net::IpAddr>> {
        let mut q = op::Query::new();
        let name = rr::Name::from_str_relaxed(host)
            .map_err(|_x| anyhow!("invalid domain: {}", host))?
            .append_domain(&rr::Name::root())?; // makes it FQDN
        q.set_name(name);
        q.set_query_type(record_type);
        // Concurrent connections often need the same A or AAAA record before
        // the response cache has it. Share only resolver-generated questions:
        // requests forwarded by the DNS server can carry client-specific EDNS.
        let result = self
            .pending_lookups
            .work(q.clone(), || async move {
                let mut m = op::Message::query();
                m.add_query(q);
                m.metadata.recursion_desired = true;

                let result = self.exchange(&m).await.and_then(|reply| {
                    let mut ips = Self::ip_list_of_message(&reply);
                    // An upstream may put records of the other family in the
                    // answer section; only keep the family that was asked for.
                    match record_type {
                        rr::RecordType::A => ips.retain(|ip| ip.is_ipv4()),
                        rr::RecordType::AAAA => ips.retain(|ip| ip.is_ipv6()),
                        _ => {}
                    }
                    anyhow::ensure!(
                        !ips.is_empty(),
                        "no record for hostname: {}",
                        host
                    );
                    Ok(ips)
                });
                result.map_err(|e| e.into_boxed_dyn_error().into())
            })
            .await;
        Ok(result?)
    }

    #[instrument(skip_all, level = "trace")]
    async fn exchange(&self, message: &op::Message) -> anyhow::Result<op::Message> {
        let q = message
            .queries
            .first()
            .ok_or_else(|| anyhow!("invalid query"))?;

        trace!(q = q.to_string(), "start");

        let cache_generation = if let Some(lru_lock) = &self.lru_cache
            && let Ok(guard) = lru_lock.read()
        {
            if let Some(Ok(cached)) = guard.entries.get(q, Instant::now()).map(|c| {
                c.inspect_err(|x| warn!("failed to get cached message: {}", x))
            }) {
                trace!(
                    q = q.to_string(),
                    "cache hit for DNS query, returning cached response",
                );
                let mut reply = build_dns_response_message(message, true);
                reply.add_answers(cached.answers.iter().cloned());
                return Ok(reply);
            }
            Some(guard.generation)
        } else {
            None
        };

        trace!(q = q.to_string(), "querying resolver");
        let res =
            self.exchange_no_cache(message, cache_generation)
                .await
                .map(|mut r| {
                    if let Some(edns) = r.edns.as_mut() {
                        // Remove only padding options, keep everything else
                        edns.options_mut().remove(rr::rdata::opt::EdnsCode::Padding);
                    }
                    r
                });
        trace!(q = q.to_string(), "query completed");
        res
    }

    async fn exchange_no_cache(
        &self,
        message: &op::Message,
        cache_generation: Option<u64>,
    ) -> anyhow::Result<op::Message> {
        let q = message.queries.first().unwrap();

        let query = async move {
            if EnhancedResolver::is_ip_request(q) {
                return self.ip_exchange(message).await;
            }

            if let Some(matched) = self.match_policy(message) {
                return EnhancedResolver::batch_exchange(matched, message).await;
            }

            EnhancedResolver::batch_exchange(&self.main, message).await
        };

        let rv = query.await;

        if let Ok(msg) = &rv
            && let Some(generation) = cache_generation
            && let Some(lru_lock) = &self.lru_cache
            && !(q.query_type() == rr::RecordType::TXT
                && q.name().to_ascii().starts_with("_acme-challenge."))
            && msg.metadata.response_code != op::ResponseCode::NXDomain
            && !is_server_failure(msg)
            && !msg.metadata.truncation
            && {
                let ips = EnhancedResolver::ip_list_of_message(msg);
                ips.is_empty() || ips.iter().any(|ip| !ip.is_unspecified())
            }
            && let Ok(guard) = lru_lock.read()
            && guard.generation == generation
        {
            guard
                .entries
                .insert(q.clone(), Ok(msg.clone()), Instant::now());
        }

        rv
    }

    fn clear_answers(&self) {
        if let Some(lru_lock) = &self.lru_cache
            && let Ok(mut guard) = lru_lock.write()
        {
            guard.entries = hickory_resolver::ResponseCache::new(
                guard.capacity,
                Default::default(),
            );
            guard.generation = guard.generation.wrapping_add(1);
            trace!("lru_cache cleared");
        }
        self.pending_lookups.clear();
    }

    fn is_proxy_server_domain(&self, host: &str) -> bool {
        self.proxy_server_domains
            .as_ref()
            .is_some_and(|domains| domains.search(&normalize_domain(host)).is_some())
    }

    fn hosts_entry(&self, host: &str) -> Option<&[net::IpAddr]> {
        let node = self.hosts.as_ref()?.search(&normalize_domain(host))?;
        node.get_data().map(Vec::as_slice)
    }

    fn fake_dns_for(&self, host: &str) -> Option<&FakeDns> {
        self.fake_dns.as_ref().filter(|pool| {
            !self.is_proxy_server_domain(host) && !pool.should_skip(host)
        })
    }

    fn match_policy(&self, m: &op::Message) -> Option<&Vec<ThreadSafeDNSClient>> {
        if self.policy.is_empty() {
            return None;
        }
        let domain = EnhancedResolver::domain_name_of_message(m)?;
        self.policy.iter().find_map(|policy| match policy {
            Policy::Domains(trie) => trie.search(&domain)?.get_data(),
            Policy::RuleSets(names, clients) => {
                self.rule_sets.matches(names, &domain).then_some(clients)
            }
        })
    }

    #[instrument(skip_all, level = "trace")]
    async fn ip_exchange(
        &self,
        message: &op::Message,
    ) -> anyhow::Result<op::Message> {
        if let Some(matched) = self.match_policy(message) {
            return EnhancedResolver::batch_exchange(matched, message).await;
        }

        let main_query = EnhancedResolver::batch_exchange(&self.main, message);

        let Some(fallback) = &self.fallback else {
            return main_query.await;
        };

        let domain =
            EnhancedResolver::domain_name_of_message(message).unwrap_or_default();
        match self.fallback_decision(&domain, None) {
            Decision::Nameserver => return main_query.await,
            Decision::Fallback => {
                return EnhancedResolver::batch_exchange(fallback, message).await;
            }
            Decision::NeedIp => {}
        }

        if self.is_fallback_in_cooldown() {
            let main_result = main_query.await;
            if let Ok(mut main_msg) = main_result {
                if self.main_answer_is_usable(&domain, &main_msg) {
                    return Ok(main_msg);
                }
                Self::clamp_answer_ttl(&mut main_msg, DEGRADED_MAIN_ANSWER_MAX_TTL);
                debug!(
                    "fallback DNS is in cooldown, using the main resolver's answer \
                     for {}",
                    domain
                );
                return Ok(main_msg);
            }
            // Main also failed; try fallback as a last resort.
            let fallback_result = match tokio::time::timeout(
                FALLBACK_QUERY_TIMEOUT,
                EnhancedResolver::batch_exchange(fallback, message),
            )
            .await
            {
                Ok(r) => r,
                Err(_) => Err(anyhow!("fallback DNS query timed out")),
            };
            return match fallback_result {
                Ok(res) => {
                    self.clear_fallback_cooldown();
                    Ok(res)
                }
                Err(err) => {
                    self.mark_fallback_failed();
                    Err(anyhow!(
                        "both main and fallback DNS failed: main: {:#}; fallback: \
                         {err:#}",
                        main_result.unwrap_err()
                    ))
                }
            };
        }

        // Query main and fallback concurrently so a polluted or failed main
        // answer doesn't add a second round trip. The fallback future is
        // driven while main is pending and its result kept if it finishes
        // first; it is dropped if main's answer is accepted.
        let mut main_query = std::pin::pin!(main_query);
        let mut fallback_query =
            std::pin::pin!(EnhancedResolver::batch_exchange(fallback, message));
        let mut fallback_result = None;
        let main_result = loop {
            tokio::select! {
                r = &mut main_query => break r,
                r = &mut fallback_query, if fallback_result.is_none() => {
                    fallback_result = Some(r);
                }
            }
        };

        if let Ok(ref main_msg) = main_result
            && self.main_answer_is_usable(&domain, main_msg)
        {
            return main_result;
        }

        let fallback_result = match fallback_result {
            Some(r) => r,
            None => match tokio::time::timeout(FALLBACK_QUERY_TIMEOUT, fallback_query)
                .await
            {
                Ok(r) => r,
                Err(_) => Err(anyhow!("fallback DNS query timed out")),
            },
        };

        match fallback_result {
            Ok(res) => {
                self.clear_fallback_cooldown();
                Ok(res)
            }
            Err(err) => {
                self.mark_fallback_failed();
                match main_result {
                    Ok(mut main_msg) => {
                        Self::clamp_answer_ttl(
                            &mut main_msg,
                            DEGRADED_MAIN_ANSWER_MAX_TTL,
                        );
                        warn!(
                            "fallback DNS failed ({err:#}), using the main \
                             resolver's answer for {}",
                            domain
                        );
                        Ok(main_msg)
                    }
                    Err(main_err) => Err(anyhow!(
                        "both main and fallback DNS failed: main: {main_err:#}; \
                         fallback: {err:#}"
                    )),
                }
            }
        }
    }

    fn main_answer_is_usable(&self, domain: &str, msg: &op::Message) -> bool {
        let ip_list = EnhancedResolver::ip_list_of_message(msg);
        ip_list
            .first()
            .is_some_and(|ip| self.fallback_decision(domain, Some(*ip)) == Decision::Nameserver)
    }

    fn is_fallback_in_cooldown(&self) -> bool {
        self.fallback_cooldown
            .lock()
            .ok()
            .and_then(|guard| guard.until)
            .is_some_and(|until| Instant::now() < until)
    }

    fn mark_fallback_failed(&self) {
        // Don't penalize fallback resolvers before router/outbound manager are
        // bound under `respect-rules` (when dials fall back to DIRECT).
        if self.rule_dispatch.as_ref().is_some_and(|rd| !rd.is_ready()) {
            return;
        }
        if let Ok(mut guard) = self.fallback_cooldown.lock() {
            let cooldown =
                Self::fallback_backoff_duration(guard.consecutive_failures);
            guard.consecutive_failures =
                guard.consecutive_failures.saturating_add(1);
            guard.until = Some(Instant::now() + cooldown);
        }
    }

    fn clear_fallback_cooldown(&self) {
        if let Ok(mut guard) = self.fallback_cooldown.lock() {
            *guard = FallbackCooldownState::default();
        }
    }

    fn fallback_backoff_duration(consecutive_failures: u32) -> Duration {
        let factor = 1u32.checked_shl(consecutive_failures.min(4)).unwrap_or(16);
        FALLBACK_BASE_COOLDOWN
            .saturating_mul(factor)
            .min(FALLBACK_MAX_COOLDOWN)
    }

    fn clamp_answer_ttl(msg: &mut op::Message, max_ttl: u32) {
        for rec in &mut msg.answers {
            rec.ttl = rec.ttl.min(max_ttl);
        }
    }

    fn fallback_decision(&self, domain: &str, ip: Option<net::IpAddr>) -> Decision {
        self.fallback_filter
            .decide(domain, ip, self.mmdb.as_ref(), &self.rule_sets)
    }

    // helpers
    fn is_ip_request(q: &op::Query) -> bool {
        q.query_class() == rr::DNSClass::IN
            && (q.query_type() == rr::RecordType::A
                || q.query_type() == rr::RecordType::AAAA)
    }

    fn domain_name_of_message(m: &op::Message) -> Option<String> {
        m.queries
            .first()
            .map(|x| normalize_domain(&x.name().to_ascii()))
    }

    pub(crate) fn ip_list_of_message(m: &op::Message) -> Vec<net::IpAddr> {
        // Match on the decoded RData rather than `record_type()`: a record
        // with an empty RDATA decodes as `RData::Update0(A)` and still
        // reports type A, so filtering on the type alone lets malformed
        // upstream answers through.
        m.answers
            .iter()
            .filter_map(|r| match &r.data {
                rr::RData::A(v4) => Some(net::IpAddr::V4(**v4)),
                rr::RData::AAAA(v6) => Some(net::IpAddr::V6(**v6)),
                _ => None,
            })
            .collect()
    }

    async fn save_reverse_lookup(&self, ip: net::IpAddr, domain: String) {
        if let Some(lru) = &self.reverse_lookup_cache {
            trace!("reverse lookup cache insert: {} -> {}", ip, domain);
            lru.write().await.insert(ip, domain);
        }
    }
}

impl EnhancedResolver {
    fn clients(&self) -> Vec<ThreadSafeDNSClient> {
        let mut clients = self.main.clone();
        clients.extend(self.fallback.iter().flatten().cloned());
        for policy in &self.policy {
            match policy {
                Policy::Domains(trie) => trie.traverse(|_, group| {
                    clients.extend(group.iter().cloned());
                    true
                }),
                Policy::RuleSets(_, group) => {
                    clients.extend(group.iter().cloned());
                }
            }
        }
        for resolver in [&self.proxy_resolver, &self.bootstrap]
            .into_iter()
            .flatten()
        {
            clients.extend(resolver.clients());
        }
        clients
    }
}

#[async_trait]
impl ClashResolver for EnhancedResolver {
    #[instrument(skip(self), level = "trace")]
    async fn resolve(
        &self,
        host: &str,
        enhanced: bool,
    ) -> anyhow::Result<Option<net::IpAddr>> {
        if let Some(ip) = parse_ip_literal(host) {
            return Ok(Some(ip));
        }

        match self.ipv6.load(Relaxed) {
            true => {
                let fut1 = self
                    .resolve_v6(host, enhanced)
                    .map(|x| x.map(|v6| v6.map(net::IpAddr::from)));
                let fut2 = self
                    .resolve_v4(host, enhanced)
                    .map(|x| x.map(|v4| v4.map(net::IpAddr::from)));

                let futs = vec![fut1.boxed(), fut2.boxed()];
                let r = futures::future::select_ok(futs).await?;
                if r.0.is_some() || r.1.is_empty() {
                    return Ok(r.0);
                }
                let r = futures::future::select_all(r.1).await;
                r.0
            }
            false => self
                .resolve_v4(host, enhanced)
                .await
                .map(|ip| ip.map(net::IpAddr::from)),
        }
    }

    #[instrument(skip(self), level = "trace")]
    async fn resolve_v4(
        &self,
        host: &str,
        enhanced: bool,
    ) -> anyhow::Result<Option<net::Ipv4Addr>> {
        if let Ok(ip) = host.parse::<net::Ipv4Addr>() {
            return Ok(Some(ip));
        }

        if let Some(v) = self.hosts_entry(host) {
            return Ok(pick_v4(v));
        }

        if enhanced && let Some(fake) = self.fake_dns_for(host) {
            return Ok(fake.lookup_v4(host).await);
        }

        match self.lookup_ip(host, rr::RecordType::A).await {
            Ok(result) => Ok(result
                .iter()
                .filter_map(|ip| match ip {
                    net::IpAddr::V4(v4) => Some(*v4),
                    _ => None,
                })
                .choose(&mut rand::rng())),
            Err(e) => Err(e),
        }
    }

    #[instrument(skip(self), level = "trace")]
    async fn resolve_v6(
        &self,
        host: &str,
        enhanced: bool,
    ) -> anyhow::Result<Option<net::Ipv6Addr>> {
        if let Some(std::net::IpAddr::V6(ip)) = parse_ip_literal(host) {
            return Ok(Some(ip));
        }

        if !self.ipv6.load(Relaxed) {
            return Err(Error::DNSError("ipv6 disabled".into()).into());
        }

        if let Some(v) = self.hosts_entry(host) {
            return Ok(pick_v6(v));
        }

        if enhanced && let Some(fake) = self.fake_dns_for(host) {
            return Ok(fake.lookup_v6(host).await);
        }

        match self.lookup_ip(host, rr::RecordType::AAAA).await {
            Ok(result) => Ok(result
                .iter()
                .filter_map(|ip| match ip {
                    net::IpAddr::V6(v6) => Some(*v6),
                    _ => None,
                })
                .choose(&mut rand::rng())),

            Err(e) => Err(e),
        }
    }

    #[instrument(skip(self))]
    async fn cached_for(&self, ip: net::IpAddr) -> Option<String> {
        if let Some(lru) = &self.reverse_lookup_cache
            && let Some(cached) = lru.read().await.peek(&ip)
        {
            trace!("reverse lookup cache hit: {cached} -> {ip}");
            return Some(cached.clone());
        }

        None
    }

    async fn exchange_uncached(
        &self,
        message: &op::Message,
    ) -> anyhow::Result<op::Message> {
        anyhow::ensure!(!message.queries.is_empty(), "invalid query");
        self.exchange_no_cache(message, None).await
    }

    #[instrument(skip(self), level = "trace")]
    async fn exchange(&self, message: &op::Message) -> anyhow::Result<op::Message> {
        let rv = self.exchange(message).await?;
        let hostname = message
            .queries
            .first()
            .unwrap()
            .name()
            .to_utf8()
            .trim_end_matches('.')
            .to_owned();
        let ip_list = EnhancedResolver::ip_list_of_message(&rv);
        if !ip_list.is_empty() {
            for ip in ip_list {
                self.save_reverse_lookup(ip, hostname.clone()).await;
            }
        }
        Ok(rv)
    }

    fn ipv6(&self) -> bool {
        self.ipv6.load(Relaxed)
    }

    fn set_ipv6(&self, enable: bool) {
        self.ipv6.store(enable, Relaxed);
    }

    fn kind(&self) -> ResolverKind {
        ResolverKind::Clash
    }

    fn proxy_server_resolver(&self) -> Option<ThreadSafeDNSResolver> {
        Some(self.proxy_resolver.clone()?)
    }

    /// Clear DNS caches under memory pressure.
    /// - reverse_lookup_cache: cleared immediately (Arc<RwLock<LruCache>>)
    /// - lru_cache: ResponseCache replaced with a clean instance.
    async fn reset_connections(&self) {
        futures::future::join_all(self.clients().iter().map(|c| c.reset())).await;
    }

    async fn clear_cache(&self) {
        if let Some(lru) = &self.reverse_lookup_cache {
            let mut guard = lru.write().await;
            guard.clear();
            trace!("reverse_lookup_cache cleared due to memory pressure");
        }
        self.clear_answers();
        if let Some(resolver) = &self.proxy_resolver {
            resolver.clear_answers();
        }
        crate::app::dns::bump_dns_cache_epoch();
    }

    async fn rule_set_loaded(&self, name: &str) {
        if self.policy.iter().any(|policy| {
            matches!(policy, Policy::RuleSets(names, _) if names.iter().any(|x| x == name))
        }) || self.fallback_filter.uses_rule_set(name)
        {
            self.clear_answers();
        }
    }

    async fn answers_with_fake_ip(&self, host: &str) -> bool {
        if self.hosts_entry(host).is_some() {
            return false;
        }
        self.fake_dns_for(host).is_some()
    }

    fn fake_ip_enabled(&self) -> bool {
        self.fake_dns.is_some()
    }

    async fn local_response(&self, request: &op::Message) -> Option<op::Message> {
        let query = request.queries.first()?;
        let kind = query.query_type();
        if !matches!(kind, rr::RecordType::A | rr::RecordType::AAAA) {
            return None;
        }
        let fqdn = query.name().to_ascii();
        let host = fqdn.trim_end_matches('.');
        let wants_v4 = kind == rr::RecordType::A;
        let data = match self.hosts_entry(host) {
            // Not saved for the reverse lookup: the dispatcher would dial the
            // name, which a remote proxy resolves without `hosts`.
            Some(ips) if wants_v4 => pick_v4(ips).map(rr::RData::from),
            Some(ips) if self.ipv6() => pick_v6(ips).map(rr::RData::from),
            Some(_) => None,
            None => {
                let pool = self.fake_dns_for(host)?;
                if wants_v4 {
                    pool.lookup_v4(host).await.map(rr::RData::from)
                } else if self.ipv6() {
                    pool.lookup_v6(host).await.map(rr::RData::from)
                } else {
                    None
                }
            }
        };
        let mut response = build_dns_response_message(request, true);
        response.add_answers(data.map(|data| {
            rr::Record::from_rdata(
                query.name().clone(),
                super::super::server::DEFAULT_DNS_SERVER_TTL,
                data,
            )
        }));
        Some(response)
    }

    async fn is_fake_ip(&self, ip: std::net::IpAddr) -> bool {
        let Some(pool) = self.fake_dns.as_ref().and_then(|fake| fake.pool(ip))
        else {
            return false;
        };
        pool.is_fake_ip(ip).await
    }

    async fn is_fake_ip_range(&self, ip: std::net::IpAddr) -> bool {
        let Some(pool) = self.fake_dns.as_ref().and_then(|fake| fake.pool(ip))
        else {
            return false;
        };
        pool.is_lease_ip(ip)
    }

    async fn reverse_lookup(&self, ip: net::IpAddr) -> Option<String> {
        debug!("reverse lookup: {}", ip);
        let pool = self.fake_dns.as_ref()?.pool(ip)?;
        pool.reverse_lookup(ip).await
    }

    async fn flush_fakeip(&self) {
        if let Some(fake) = &self.fake_dns {
            for pool in [&fake.ipv4, &fake.ipv6].into_iter().flatten() {
                pool.flush().await;
            }
        }
        crate::app::dns::bump_dns_cache_epoch();
    }
}

#[cfg(test)]
mod tests;
