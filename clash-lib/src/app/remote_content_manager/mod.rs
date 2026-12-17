use super::dns::ThreadSafeDNSResolver;
use crate::{
    app::net::OutboundInterface,
    common::{
        errors::{IntoIoResultExt as _, new_io_error},
        singleflight::SingleFlight,
        socket_mark::SocketMark,
        timed_future::TimedFuture,
        tls::GLOBAL_ROOT_STORE,
        utils::serialize_duration,
    },
    proxy::{AnyOutboundHandler, AnyStream, OutboundHandler, OutboundType},
    session::Session,
};
use anyhow::Context;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures::{StreamExt, stream::FuturesUnordered};
use http_body_util::Empty;
use hyper::Request;
use hyper_util::rt::TokioIo;
use portable_atomic::AtomicU64;
use serde::Serialize;
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::{RwLock, Semaphore};
use tokio_util::sync::CancellationToken;
use tracing::{debug, instrument, trace, warn};

pub mod healthcheck;
pub mod providers;

type UrlTestResult = Result<(Duration, Duration), (std::io::ErrorKind, String)>;
/// Handler identity, URL, timeout. The identity keeps a replacement handler
/// with the same name from joining the old one's test.
type UrlTestKey = (usize, String, Duration);
/// The `Weak` keeps the address in the key from being reused.
type FinishedUrlTest =
    (std::time::Instant, Weak<dyn OutboundHandler>, UrlTestResult);

/// Bounds memory and sockets when a user tests a large group or provider.
const MANUAL_TEST_CONCURRENCY: usize = 100;
const DEFAULT_URL_TEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Finished tests are kept this long so automatic checks can reuse them.
const URL_TEST_RETENTION: Duration = Duration::from_secs(3600);
const MAX_DELAY_HISTORY: usize = 10;
/// API clients choose the test URL, so only the latest ones are kept.
const MAX_TEST_URLS: usize = 32;

#[derive(Clone, Serialize)]
pub struct DelayHistory {
    time: DateTime<Utc>,
    #[serde(serialize_with = "serialize_duration")]
    delay: Duration,
}

/// Results of the tests against one URL.
#[derive(Clone, Serialize)]
pub struct UrlHealth {
    alive: bool,
    history: VecDeque<DelayHistory>,
}

fn push_delay(history: &mut VecDeque<DelayHistory>, delay: DelayHistory) {
    if history.len() == MAX_DELAY_HISTORY {
        history.pop_front();
    }
    history.push_back(delay);
}

struct ProxyState {
    alive: bool,
    /// Tests against any URL.
    delay_history: VecDeque<DelayHistory>,
    url_health: hashlink::LruCache<String, UrlHealth>,
    /// Consecutive failure count for fixed-interval backoff.
    /// Incremented on failure, reset to 0 on success.
    /// Used by `check()` to skip dead proxies: after 3+ consecutive
    /// failures, a proxy is tested only every `backoff_rounds` rounds
    /// (default 12 rounds, configurable via CLASH_RS_BACKOFF_ROUNDS env var).
    /// This minimizes the impact of permanently-dead nodes (e.g. AnyTLS
    /// servers that are down) while still detecting when they come back.
    consecutive_failures: u32,
    /// Last healthcheck round (global `check_round`) this proxy was tested
    /// in. Lets url-test groups notice a new round of results.
    last_test_round: u64,
    /// Automatic checks that included this proxy but skipped it since it was
    /// last tested. Drives the backoff together with `consecutive_failures`.
    rounds_since_test: u64,
    /// When `rounds_since_test` last advanced or the proxy was last tested.
    /// Checks within their `max_age` of it don't count another round.
    last_round_at: Option<tokio::time::Instant>,
}

impl Default for ProxyState {
    fn default() -> Self {
        Self {
            // Until a test fails.
            alive: true,
            delay_history: VecDeque::new(),
            url_health: hashlink::LruCache::new(MAX_TEST_URLS),
            consecutive_failures: 0,
            last_test_round: 0,
            rounds_since_test: 0,
            last_round_at: None,
        }
    }
}

type SharedProxyState = Arc<Mutex<ProxyState>>;

/// The state of each proxy by handler, since proxies of different providers can
/// have the same name. The `Weak` keeps an address from being reused.
#[derive(Default)]
struct ProxyStates(HashMap<usize, (Weak<dyn OutboundHandler>, SharedProxyState)>);

impl ProxyStates {
    fn get(&self, proxy: &AnyOutboundHandler) -> Option<MutexGuard<'_, ProxyState>> {
        let (_, state) = self.0.get(&handler_id(proxy))?;
        Some(state.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn entry(&mut self, proxy: &AnyOutboundHandler) -> MutexGuard<'_, ProxyState> {
        self.shared(proxy)
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn shared(&mut self, proxy: &AnyOutboundHandler) -> &mut SharedProxyState {
        let (_, state) = self
            .0
            .entry(handler_id(proxy))
            .or_insert_with(|| (Arc::downgrade(proxy), Default::default()));
        state
    }
}

fn handler_id(proxy: &AnyOutboundHandler) -> usize {
    Arc::as_ptr(proxy) as *const () as usize
}

/// Liveness and latency of every proxy, and the URL tests that measure them.
#[derive(Clone)]
pub struct ProxyHealth {
    pub(crate) unified_delay: Arc<AtomicBool>,
    default_interface: Arc<RwLock<Option<OutboundInterface>>>,
    proxy_state: Arc<RwLock<ProxyStates>>,
    dns_resolver: ThreadSafeDNSResolver,
    /// Firewall Mark for url test
    fw_mark: Option<SocketMark>,
    /// Monotonically increasing counter, incremented each time `check()` is
    /// called. The backoff itself is counted per proxy
    /// (`ProxyState::rounds_since_test`), so checks of other groups don't
    /// shorten it.
    check_round: Arc<AtomicU64>,
    /// Rounds to wait before re-testing a consistently-failing proxy (cf>=3).
    /// Configurable via `CLASH_RS_BACKOFF_ROUNDS` env var (default 12 rounds).
    /// A dead proxy is tested once every N rounds; if it succeeds,
    /// `consecutive_failures` resets to 0 and normal per-round testing resumes.
    backoff_rounds: u64,
    /// Shared semaphore limiting concurrent automatic healthcheck requests
    /// across all groups and providers.
    /// Configurable via `CLASH_RS_HEALTHCHECK_CONCURRENCY` env var (default 8).
    /// Limits CPU/memory burst on low-RAM routers when many proxies are alive.
    check_semaphore: Arc<Semaphore>,
    /// Like `check_semaphore`, for tests a user is waiting for (default 100).
    manual_semaphore: Arc<Semaphore>,
    /// See [`ProxyHealth::shutdown_token`].
    shutdown: CancellationToken,
    url_tests: Arc<SingleFlight<UrlTestKey, UrlTestResult>>,
    finished_url_tests: Arc<Mutex<HashMap<UrlTestKey, FinishedUrlTest>>>,
    /// Generation counter bumped whenever proxy health, delay, selection, or
    /// provider membership mutates (used for UDP route cache invalidation).
    route_epoch: Arc<AtomicU64>,
}

#[derive(Clone, Default)]
pub struct SiteTuning {
    pub delay_weight: Option<f64>,
    pub packet_loss_weight: Option<f64>,
    pub rtt_weight: Option<f64>,
    pub alive_penalty: Option<f64>,
}

/// See [`ProxyHealth::health_metrics`].
#[derive(Default)]
pub(crate) struct HealthMetrics {
    pub alive: bool,
    /// `None` while the proxy is dead.
    pub last_delay: Option<Duration>,
    pub packet_loss: Option<f64>,
    pub rtt: Option<f64>,
}

fn packet_loss(history: &VecDeque<DelayHistory>) -> Option<f64> {
    if history.is_empty() {
        return None;
    }
    let failed_count = history.iter().filter(|x| x.delay.is_zero()).count();
    Some(failed_count as f64 / history.len() as f64)
}

fn rtt(history: &VecDeque<DelayHistory>) -> Option<f64> {
    let (sum, n) = history
        .iter()
        .filter(|x| !x.delay.is_zero())
        .fold((0.0, 0usize), |(sum, n), x| {
            (sum + x.delay.as_millis_f64(), n + 1)
        });
    (n > 0).then(|| sum / n as f64)
}

fn into_io_result(r: UrlTestResult) -> std::io::Result<(Duration, Duration)> {
    r.map_err(|(kind, msg)| std::io::Error::new(kind, msg))
}

impl ProxyHealth {
    /// Without a routing mark or an interface.
    #[cfg(test)]
    pub(crate) fn for_test(dns_resolver: ThreadSafeDNSResolver) -> Self {
        Self::new(dns_resolver, None, false, Default::default())
    }

    pub(crate) fn new(
        dns_resolver: ThreadSafeDNSResolver,
        fw_mark: Option<SocketMark>,
        unified_delay: bool,
        default_interface: Arc<RwLock<Option<OutboundInterface>>>,
    ) -> Self {
        let backoff_rounds = std::env::var("CLASH_RS_BACKOFF_ROUNDS")
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|v: &u64| *v > 0)
            .unwrap_or(12);
        let concurrency = std::env::var("CLASH_RS_HEALTHCHECK_CONCURRENCY")
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|v: &usize| *v > 0);
        Self {
            unified_delay: Arc::new(AtomicBool::new(unified_delay)),
            dns_resolver,
            default_interface,
            proxy_state: Default::default(),
            fw_mark,
            check_round: Arc::new(AtomicU64::new(0)),
            backoff_rounds,
            check_semaphore: Arc::new(Semaphore::new(concurrency.unwrap_or(8))),
            manual_semaphore: Arc::new(Semaphore::new(
                concurrency.unwrap_or(MANUAL_TEST_CONCURRENCY),
            )),
            shutdown: CancellationToken::new(),
            url_tests: Default::default(),
            finished_url_tests: Default::default(),
            route_epoch: Arc::new(AtomicU64::new(1)),
        }
    }

    #[inline]
    pub(crate) fn route_epoch(&self) -> u64 {
        self.route_epoch.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn route_epoch_handle(&self) -> Arc<AtomicU64> {
        self.route_epoch.clone()
    }

    #[inline]
    pub(crate) fn bump_route_epoch(&self) {
        self.route_epoch.fetch_add(1, Ordering::Release);
    }

    /// Parent token of the background tasks (health checks, provider
    /// refreshes, group persistence) built for this configuration.
    pub fn shutdown_token(&self) -> &CancellationToken {
        &self.shutdown
    }

    /// Stop the background tasks built for this configuration. Called when a
    /// reload replaces it, since reference cycles between handlers, providers
    /// and the outbound registry can keep the old ones from being dropped.
    pub fn stop(&self) {
        self.shutdown.cancel();
    }

    /// Handy wrapper of `url_test` that checks multiple proxies
    /// Implements fixed-interval backoff for consistently-failing proxies
    /// to minimize the impact of dead nodes while still detecting revival.
    ///
    /// `force` controls whether backoff is applied:
    /// - `false` (automatic health checks): proxies with 3+ consecutive
    ///   failures are tested only once every `backoff_rounds` rounds, so dead
    ///   nodes don't waste CPU/bandwidth on a 78 BogoMIPS router.
    /// - `true` (manual user-triggered latency test): backoff is bypassed and
    ///   every node is tested, because the user explicitly asked for a fresh
    ///   result (e.g. after restarting a server, or to verify the backoff list
    ///   is still accurate).
    pub async fn check(
        &self,
        outbounds: &Vec<AnyOutboundHandler>,
        url: &str,
        timeout: Option<Duration>,
        force: bool,
    ) -> Vec<std::io::Result<(Duration, Duration)>> {
        self.check_with_max_age(outbounds, url, timeout, force, Duration::ZERO)
            .await
    }

    /// Like [`Self::check`], but reuses a test of the same proxy and URL
    /// that finished within `max_age`.
    #[instrument(skip(self, outbounds))]
    pub async fn check_with_max_age(
        &self,
        outbounds: &Vec<AnyOutboundHandler>,
        url: &str,
        timeout: Option<Duration>,
        force: bool,
        max_age: Duration,
    ) -> Vec<std::io::Result<(Duration, Duration)>> {
        let round = self
            .check_round
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;

        // Determine which proxies to test vs skip (exponential backoff)
        let mut to_test = Vec::with_capacity(outbounds.len());
        let mut results = Vec::with_capacity(outbounds.len());

        {
            let now = tokio::time::Instant::now();
            let mut state = self.proxy_state.write().await;
            for (index, outbound) in outbounds.iter().enumerate() {
                let mut entry = state.entry(outbound);
                let cf = entry.consecutive_failures;
                if !force && cf >= 3 {
                    // Fixed-interval backoff: a consistently-failing proxy is
                    // re-tested once every `backoff_rounds` automatic checks
                    // that include it (default 12 = ~60min at 5min/round,
                    // configurable via CLASH_RS_BACKOFF_ROUNDS). Rounds are
                    // counted per proxy, so other groups' checks don't
                    // shorten the backoff. On success the proxy is
                    // reactivated (consecutive_failures reset to 0).
                    // Groups sharing a proxy count one round per `max_age`.
                    let backoff = self.backoff_rounds;
                    let same_round = entry
                        .last_round_at
                        .is_some_and(|t| now.saturating_duration_since(t) < max_age);
                    let elapsed = if same_round {
                        entry.rounds_since_test
                    } else {
                        entry.rounds_since_test.saturating_add(1)
                    };
                    if elapsed < backoff {
                        if !same_round {
                            entry.rounds_since_test = elapsed;
                            entry.last_round_at = Some(now);
                        }
                        results.push((
                            index,
                            Err(new_io_error(format!(
                                "healthcheck skipped (backoff: {} consecutive \
                                 failures, next test in {} round(s))",
                                cf,
                                backoff - elapsed
                            ))),
                        ));
                        continue;
                    }
                }
                entry.rounds_since_test = 0;
                entry.last_round_at = Some(now);
                entry.last_test_round = round;
                to_test.push((index, outbound.clone()));
            }
        }

        let mut futs = vec![];
        for (index, outbound) in to_test {
            let url = url.to_owned();
            let manager = self.clone();
            futs.push(async move {
                let proxy_name = outbound.name().to_owned();
                let result = manager
                    .shared_url_test(outbound, &url, timeout, max_age, force)
                    .await;
                let result = into_io_result(result).inspect_err(|e| {
                    warn!("healthcheck {} -> {} failed: {}", proxy_name, url, e)
                });
                (index, result)
            });
        }

        let futs: FuturesUnordered<_> = futs.into_iter().collect();
        results.extend(futs.collect::<Vec<_>>().await);
        results.sort_by_key(|(index, _)| *index);
        results.into_iter().map(|(_, result)| result).collect()
    }

    /// Makes each proxy of `new` share the state of the proxy with the same
    /// name in `old`, the previous version of the list. So the result of a test
    /// still running on the old one counts for both. Proxies sharing a name are
    /// matched in order. Also forgets the proxies that no longer exist.
    async fn carry_over(
        &self,
        old: &[AnyOutboundHandler],
        new: &[AnyOutboundHandler],
    ) {
        let mut states = self.proxy_state.write().await;
        states.0.retain(|_, (proxy, _)| proxy.strong_count() > 0);
        let mut by_name = HashMap::<_, VecDeque<_>>::new();
        for proxy in old {
            let state = states.shared(proxy).clone();
            by_name.entry(proxy.name()).or_default().push_back(state);
        }
        for proxy in new {
            let state = by_name.get_mut(proxy.name()).and_then(VecDeque::pop_front);
            if let Some(state) = state {
                *states.shared(proxy) = state;
            }
        }
    }

    #[cfg(test)]
    pub fn check_round(&self) -> u64 {
        self.check_round.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub async fn last_test_round_for(&self, proxies: &[AnyOutboundHandler]) -> u64 {
        let state = self.proxy_state.read().await;
        proxies
            .iter()
            .filter_map(|proxy| state.get(proxy).map(|s| s.last_test_round))
            .max()
            .unwrap_or(0)
    }

    pub async fn alive(&self, proxy: &AnyOutboundHandler) -> bool {
        self.proxy_state
            .read()
            .await
            .get(proxy)
            .map(|x| x.alive)
            .unwrap_or(true) // if not found, assume it's alive
    }

    #[cfg(test)]
    pub(crate) async fn alive_and_last_delay(
        &self,
        proxy: &AnyOutboundHandler,
    ) -> (bool, Option<Duration>) {
        self.proxy_state
            .read()
            .await
            .get(proxy)
            .map_or((true, None), |state| {
                (
                    state.alive,
                    state.delay_history.back().map(|history| history.delay),
                )
            })
    }

    /// [`Self::alive_and_last_delay`] for each proxy, under one lock.
    pub(crate) async fn alive_and_last_delays(
        &self,
        proxies: &[AnyOutboundHandler],
    ) -> Vec<(bool, Option<Duration>)> {
        let state = self.proxy_state.read().await;
        proxies
            .iter()
            .map(|proxy| {
                state.get(proxy).map_or((true, None), |state| {
                    (
                        state.alive,
                        state.delay_history.back().map(|history| history.delay),
                    )
                })
            })
            .collect()
    }

    /// [`Self::alive`], [`Self::last_delay`], packet loss and RTT in one
    /// lookup.
    pub(crate) async fn health_metrics(
        &self,
        proxy: &AnyOutboundHandler,
    ) -> HealthMetrics {
        let state = self.proxy_state.read().await;
        let Some(state) = state.get(proxy) else {
            return HealthMetrics {
                alive: true,
                ..Default::default()
            };
        };
        let alive = state.alive;
        HealthMetrics {
            alive,
            last_delay: state
                .delay_history
                .back()
                .map(|history| history.delay)
                .filter(|_| alive),
            packet_loss: packet_loss(&state.delay_history),
            rtt: rtt(&state.delay_history),
        }
    }

    /// Liveness, delay history and the results by test URL read together, so a
    /// check finishing in between cannot pair a stale `alive` with fresh
    /// history.
    pub async fn alive_and_history(
        &self,
        proxy: &AnyOutboundHandler,
    ) -> (bool, Vec<DelayHistory>, HashMap<String, UrlHealth>) {
        self.proxy_state.read().await.get(proxy).map_or_else(
            || (true, Vec::new(), HashMap::new()),
            |state| {
                (
                    state.alive,
                    state.delay_history.iter().cloned().collect(),
                    state
                        .url_health
                        .iter()
                        .map(|(url, health)| (url.clone(), health.clone()))
                        .collect(),
                )
            },
        )
    }

    /// `test` is the URL and delay of the test that found `alive`.
    pub async fn report_alive(
        &self,
        proxy: &AnyOutboundHandler,
        alive: bool,
        test: Option<(&str, DelayHistory)>,
    ) {
        let mut state = self.proxy_state.write().await;
        let mut entry = state.entry(proxy);
        entry.alive = alive;
        // Reset consecutive failures on success
        if alive {
            entry.consecutive_failures = 0;
        }
        if let Some((url, delay)) = test {
            push_delay(&mut entry.delay_history, delay.clone());
            if let Some(by_url) = entry.url_health.get_mut(url) {
                by_url.alive = alive;
                push_delay(&mut by_url.history, delay);
            } else {
                let history = VecDeque::from([delay]);
                entry
                    .url_health
                    .insert(url.to_owned(), UrlHealth { alive, history });
            }
        }
        drop(entry);
        drop(state);
        self.bump_route_epoch();
    }

    #[cfg(test)]
    pub(crate) async fn report_delay(
        &self,
        proxy: &AnyOutboundHandler,
        alive: bool,
        delay: Duration,
    ) {
        self.report_alive(
            proxy,
            alive,
            Some((
                "http://test/",
                DelayHistory {
                    time: Utc::now(),
                    delay,
                },
            )),
        )
        .await;
    }

    #[cfg(test)]
    pub async fn delay_history(
        &self,
        proxy: &AnyOutboundHandler,
    ) -> Vec<DelayHistory> {
        self.proxy_state
            .read()
            .await
            .get(proxy)
            .map(|x| x.delay_history.clone())
            .unwrap_or_default()
            .into()
    }

    #[cfg(test)]
    pub async fn last_delay(&self, proxy: &AnyOutboundHandler) -> Option<Duration> {
        let (alive, delay) = self.alive_and_last_delay(proxy).await;
        if alive { delay } else { None }
    }

    /// returns (actual_http_round_trip_time,
    /// overall_round_trip_time_including_tls_handshake)
    #[cfg(test)]
    pub async fn url_test(
        &self,
        outbound: AnyOutboundHandler,
        url: &str,
        timeout: Option<Duration>,
    ) -> std::io::Result<(Duration, Duration)> {
        into_io_result(
            self.shared_url_test(outbound, url, timeout, Duration::ZERO, true)
                .await,
        )
    }

    /// Joins a running test of the same handler, URL and timeout, or reuses one
    /// that finished within `max_age` or while this one was queued. `timeout`
    /// doesn't include the queueing.
    async fn shared_url_test(
        &self,
        outbound: AnyOutboundHandler,
        url: &str,
        timeout: Option<Duration>,
        max_age: Duration,
        force: bool,
    ) -> UrlTestResult {
        let queued = std::time::Instant::now();
        let semaphore = if force {
            &self.manual_semaphore
        } else {
            &self.check_semaphore
        };
        // Taken before joining, so a manual test only joins a running test and
        // never one that is still queued.
        let _permit = semaphore.acquire().await.ok(); // Never closed.
        let timeout = timeout.unwrap_or(DEFAULT_URL_TEST_TIMEOUT);
        let key = (handler_id(&outbound), url.to_owned(), timeout);
        if let Some((at, _, result)) = self
            .finished_url_tests
            .lock()
            .expect("finished_url_tests poisoned")
            .get(&key)
            && at.elapsed() < max_age.max(queued.elapsed())
        {
            return result.clone();
        }
        self.url_tests
            .work(key.clone(), || async move {
                let result = self
                    .run_url_test(&outbound, &key.1, key.2)
                    .await
                    .map_err(|e| (e.kind(), e.to_string()));
                if result.is_err() && !force {
                    let mut state = self.proxy_state.write().await;
                    let mut entry = state.entry(&outbound);
                    entry.consecutive_failures =
                        entry.consecutive_failures.saturating_add(1);
                }
                let mut finished = self
                    .finished_url_tests
                    .lock()
                    .expect("finished_url_tests poisoned");
                finished.retain(|_, (at, proxy, _)| {
                    proxy.strong_count() > 0 && at.elapsed() < URL_TEST_RETENTION
                });
                let now = std::time::Instant::now();
                finished
                    .insert(key, (now, Arc::downgrade(&outbound), result.clone()));
                result
            })
            .await
    }

    /// `timeout` covers the whole test, not each step.
    #[instrument(skip(self, outbound))]
    async fn run_url_test(
        &self,
        outbound: &AnyOutboundHandler,
        url: &str,
        timeout: Duration,
    ) -> std::io::Result<(Duration, Duration)> {
        trace!("started");
        let name = outbound.name();
        let deadline = tokio::time::Instant::now() + timeout;

        let dns_resolver = self.dns_resolver.clone();
        let tester = async move {
            let uri = url
                .parse::<http::Uri>()
                .map_err(|e| new_io_error(format!("invalid url: {url}: {e}")))?;

            let authority = uri.authority().ok_or_else(|| {
                new_io_error(format!("invalid url: {url}: no host found"))
            })?;
            let host = authority.host().to_owned();
            let port = uri.port_u16().unwrap_or(match uri.scheme_str() {
                None => 80,
                Some(s) => match s {
                    "http" => 80,
                    "https" => 443,
                    _ => {
                        return Err(new_io_error(format!(
                            "invalid url: {url}: unsupported scheme {s}"
                        )));
                    }
                },
            });

            let sess = Session {
                destination: (host.to_owned(), port).try_into()?,
                iface: self.default_interface.read().await.clone(),
                so_mark: self.fw_mark,
                ..Default::default()
            };

            let (stream, connect_delay) = tokio::time::timeout_at(
                deadline,
                TimedFuture::new(
                    outbound.connect_stream(&sess, dns_resolver.clone()),
                ),
            )
            .await
            .context("URL test timeout")
            .into_io()?;

            let stream = match stream {
                Ok(s) => s.io,
                Err(e) => {
                    if matches!(outbound.proto(), OutboundType::Anytls) {
                        let tcp_ms = connect_delay.as_millis();
                        debug!(
                            "AnyTLS {} handshake failed ({e}, {tcp_ms}ms TCP)",
                            name
                        );
                    }
                    return Err(e);
                }
            };

            let unified = self.unified_delay.load(Ordering::Relaxed);
            let request = || {
                let target = uri.path_and_query().map_or("/", |p| p.as_str());
                let builder = if unified {
                    Request::head(target)
                } else {
                    Request::get(target)
                };
                builder
                    .header(hyper::header::HOST, authority.as_str())
                    .header(
                        hyper::header::CONNECTION,
                        if unified { "keep-alive" } else { "close" },
                    )
                    .version(hyper::Version::HTTP_11)
                    .body(Empty::<Bytes>::new())
                    .map_err(new_io_error)
            };

            let mut tls_handshake_delay = None;
            let stream: AnyStream = match uri.scheme_str() {
                Some("http") => stream,
                Some("https") => {
                    let mut tls_config = rustls::ClientConfig::builder()
                        .with_root_certificates(GLOBAL_ROOT_STORE.clone())
                        .with_no_client_auth();

                    if std::env::var("SSLKEYLOGFILE").is_ok() {
                        debug!("Enabling TLS key logging");
                        tls_config.key_log = Arc::new(rustls::KeyLogFile::new());
                    }

                    let connector =
                        tokio_rustls::TlsConnector::from(Arc::new(tls_config));

                    let (stream, delay) = tokio::time::timeout_at(
                        deadline,
                        TimedFuture::new(connector.connect(
                            host.try_into().map_err(new_io_error)?,
                            stream,
                        )),
                    )
                    .await?;
                    tls_handshake_delay = Some(delay);
                    Box::new(stream?)
                }
                _ => {
                    return Err(new_io_error(format!(
                        "invalid url: {url}: unsupported scheme"
                    )));
                }
            };

            let (mut sender, conn) = tokio::time::timeout_at(
                deadline,
                hyper::client::conn::http1::handshake(TokioIo::new(stream)),
            )
            .await
            .map_err(|_| new_io_error("HTTP handshake timed out"))?
            .map_err(|e| new_io_error(format!("failed to handshake: {e}")))?;
            tokio::task::spawn(async move {
                if let Err(err) = conn.await {
                    warn!("HTTP connection error: {}", err);
                }
            });

            let (first, first_delay) = tokio::time::timeout_at(
                deadline,
                TimedFuture::new(Box::pin(sender.send_request(request()?))),
            )
            .await
            .map_err(|_| new_io_error(format!("timeout for {url}")))?;
            let first = first.map_err(|e| {
                new_io_error(format!("urltest for proxy {name} failed: {e}"))
            })?;
            trace!(status = ?first.status(), delay = ?first_delay, "URL test succeeded");
            drop(first);
            let mut delay = first_delay;
            if unified {
                // If the server closes after the first response, its successful
                // measurement still counts.
                let request_for_second = request()?;
                let second = async {
                    sender.ready().await?;
                    let (reply, duration) = TimedFuture::new(Box::pin(
                        sender.send_request(request_for_second),
                    ))
                    .await;
                    reply?;
                    Ok::<_, hyper::Error>(duration)
                };
                if let Ok(Ok(second_delay)) =
                    tokio::time::timeout_at(deadline, second).await
                {
                    delay = second_delay;
                }
            }
            // Clash API clients reserve a zero delay for a failed probe.
            let minimum = Duration::from_millis(1);
            Ok((
                delay.max(minimum),
                (connect_delay + tls_handshake_delay.unwrap_or_default() + delay)
                    .max(minimum),
            ))
        };

        let result = tester.await;

        self.report_alive(
            outbound,
            result.is_ok(),
            Some((
                url,
                DelayHistory {
                    time: Utc::now(),
                    delay: result
                        .as_ref()
                        .map(|(actual, _)| *actual)
                        .unwrap_or_default(),
                },
            )),
        )
        .await;

        result
    }

    /// Scoring weights for the kind of traffic the protocol and port suggest.
    pub fn get_site_tuning(&self, sess: &Session) -> SiteTuning {
        let is_udp = matches!(sess.network, crate::session::Network::Udp);
        let port = sess.destination.port();

        if is_udp {
            // UDP: games, VoIP, real-time - prioritize low latency
            SiteTuning {
                delay_weight: Some(0.3),
                packet_loss_weight: Some(3000.0),
                rtt_weight: Some(0.3),
                alive_penalty: Some(15000.0),
            }
        } else if port == 80 || port == 443 {
            // HTTP/HTTPS: balance latency and stability
            SiteTuning {
                delay_weight: Some(0.7),
                packet_loss_weight: Some(2000.0),
                rtt_weight: Some(0.7),
                alive_penalty: Some(8000.0),
            }
        } else if matches!(port, 21 | 22 | 115 | 989 | 990) {
            // FTP/SFTP: prioritize stability for file transfers
            SiteTuning {
                delay_weight: Some(1.2),
                packet_loss_weight: Some(1000.0),
                rtt_weight: Some(1.2),
                alive_penalty: Some(5000.0),
            }
        } else {
            // Default balanced tuning
            SiteTuning::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        app::{
            dns::{MockClashResolver, ThreadSafeDNSResolver},
            remote_content_manager::{self, DelayHistory, MAX_TEST_URLS},
        },
        config::internal::proxy::PROXY_DIRECT,
        proxy::{
            AnyOutboundHandler, Connected, ConnectedDatagram, ConnectedStream,
            ConnectorType, DialWithConnector, OutboundHandler, OutboundType, direct,
            mocks::MockDummyOutboundHandler,
            utils::test_utils::noop::{NoopOutboundHandler, NoopResolver},
        },
        session::Session,
        tests::initialize,
    };
    use chrono::Utc;
    use futures::TryFutureExt;
    use httpmock::{Method::GET, MockServer};
    use std::{net::Ipv4Addr, sync::Arc, time::Duration};

    fn proxy(name: &str) -> AnyOutboundHandler {
        Arc::new(NoopOutboundHandler { name: name.into() })
    }

    #[tokio::test]
    async fn proxies_with_the_same_name_have_their_own_health() {
        let mut health =
            remote_content_manager::ProxyHealth::for_test(Arc::new(NoopResolver));
        health.backoff_rounds = 12;
        let (mine, other) = (proxy("node"), proxy("node"));
        health.report_alive(&mine, false, None).await;
        assert!(!health.alive(&mine).await);
        assert!(health.alive(&other).await);

        // Both in one check: each keeps its own result.
        let url = "http://www.gstatic.com/generate_204";
        let proxies = vec![mine, other];
        for _ in 0..3 {
            health.check(&proxies[..1].to_vec(), url, None, false).await;
        }
        let results = health.check(&proxies, url, None, false).await;
        let skipped = results
            .iter()
            .map(|r| r.as_ref().is_err_and(|e| e.to_string().contains("backoff")));
        assert_eq!(skipped.collect::<Vec<_>>(), [true, false]);
    }

    #[tokio::test]
    async fn refreshed_proxies_keep_their_health() {
        let health =
            remote_content_manager::ProxyHealth::for_test(Arc::new(NoopResolver));
        let old = ["a", "b"].map(proxy);
        let other_provider = proxy("c");
        let delay = Duration::from_millis(50);
        health.report_delay(&old[0], true, delay).await;
        health.report_alive(&old[1], false, None).await;
        health.report_alive(&other_provider, false, None).await;

        let new = ["b", "a", "c"].map(proxy);
        health.carry_over(&old, &new).await;
        assert!(!health.alive(&new[0]).await);
        assert_eq!(health.last_delay(&new[1]).await, Some(delay));
        assert!(health.alive(&new[2]).await);

        // A test that was still running on the old handler.
        health.report_alive(&old[0], false, None).await;
        assert!(!health.alive(&new[1]).await);

        // The next update forgets what was dropped.
        drop(old);
        health.carry_over(&new, &new).await;
        assert_eq!(health.proxy_state.read().await.0.len(), 4);

        // Proxies sharing a name stay apart.
        let old = ["same", "same"].map(proxy);
        health.report_alive(&old[1], false, None).await;
        let new = ["same", "same", "same"].map(proxy);
        health.carry_over(&old, &new).await;
        assert!(health.alive(&new[0]).await);
        assert!(!health.alive(&new[1]).await);
        assert!(health.alive(&new[2]).await);
    }

    #[tokio::test]
    async fn results_are_kept_by_test_url() {
        let health =
            remote_content_manager::ProxyHealth::for_test(Arc::new(NoopResolver));
        let node = proxy("node");
        let report = async |url: &str, alive, millis| {
            let delay = DelayHistory {
                time: Utc::now(),
                delay: Duration::from_millis(millis),
            };
            health.report_alive(&node, alive, Some((url, delay))).await;
        };
        report("http://a/", true, 50).await;
        report("http://b/", false, 0).await;

        let (alive, history, by_url) = health.alive_and_history(&node).await;
        assert!(!alive);
        assert_eq!(history.len(), 2);
        let result = |url: &str| {
            by_url.get(url).map(|health| {
                let delays = health.history.iter().map(|h| h.delay.as_millis());
                (health.alive, delays.collect::<Vec<_>>())
            })
        };
        assert_eq!(result("http://a/"), Some((true, vec![50])));
        assert_eq!(result("http://b/"), Some((false, vec![0])));

        // The URLs used longest ago are dropped.
        report("http://a/", true, 60).await;
        for i in 1..MAX_TEST_URLS {
            report(&format!("http://{i}/"), true, 10).await;
        }
        let (.., by_url) = health.alive_and_history(&node).await;
        assert_eq!(by_url.len(), MAX_TEST_URLS);
        assert!(by_url.contains_key("http://a/"));
        assert!(!by_url.contains_key("http://b/"));
    }

    #[tokio::test]
    async fn url_test_rejects_an_overlong_host() {
        let manager = remote_content_manager::ProxyHealth::for_test(Arc::new(
            MockClashResolver::new(),
        ));
        let url = format!("http://{}/", "a".repeat(300));
        let handler = Arc::new(direct::Handler::new(PROXY_DIRECT));
        assert!(manager.url_test(handler, &url, None).await.is_err());
    }

    #[tokio::test]
    async fn test_proxy_health_alive() {
        initialize();

        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(GET).path("/generate_204");
            then.status(204);
        });
        let url = server.url("/generate_204");
        let warm = server.mock(|when, then| {
            when.method(httpmock::Method::HEAD).path("/warm");
            then.status(204);
        });

        let mut mock_resolver = MockClashResolver::new();
        mock_resolver
            .expect_resolve()
            .returning(|_, _| Ok(Some(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST))));
        mock_resolver.expect_ipv6().return_const(false);

        let manager =
            remote_content_manager::ProxyHealth::for_test(Arc::new(mock_resolver));

        let mock_handler: AnyOutboundHandler =
            Arc::new(direct::Handler::new(PROXY_DIRECT));

        manager
            .unified_delay
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let (delay, _) = manager
            .url_test(mock_handler.clone(), &server.url("/warm"), None)
            .await
            .unwrap();
        assert!(delay >= Duration::from_millis(1));
        warm.assert_calls(2);
        manager
            .unified_delay
            .store(false, std::sync::atomic::Ordering::Relaxed);

        manager
            .url_test(mock_handler.clone(), &url, None)
            .await
            .expect("test failed");

        assert!(manager.alive(&mock_handler).await);
        assert!(
            manager
                .last_delay(&mock_handler)
                .await
                .is_some_and(|x| x.as_nanos() > 0)
        );
        assert!(!manager.delay_history(&mock_handler).await.is_empty());

        manager.report_alive(&mock_handler, false, None).await;
        assert!(!manager.alive(&mock_handler).await);

        for _ in 0..10 {
            manager
                .url_test(mock_handler.clone(), &url, None)
                .await
                .expect("test failed");
        }

        assert!(manager.alive(&mock_handler).await);
        assert!(
            manager
                .last_delay(&mock_handler)
                .await
                .is_some_and(|x| x.as_nanos() > 0)
        );
        assert_eq!(manager.delay_history(&mock_handler).await.len(), 10);
    }

    #[tokio::test]
    async fn test_proxy_health_timeout() {
        initialize();

        let mut mock_resolver = MockClashResolver::new();
        mock_resolver.expect_resolve().returning(|_, _| {
            Ok(Some(std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))))
        });

        let manager =
            remote_content_manager::ProxyHealth::for_test(Arc::new(mock_resolver));

        let mut mock_handler = MockDummyOutboundHandler::new();
        mock_handler
            .expect_name()
            .return_const(PROXY_DIRECT.to_owned());
        mock_handler
            .expect_proto()
            .return_const(crate::proxy::OutboundType::Direct);
        mock_handler.expect_connect_stream().returning(|_, _| {
            let io = tokio_test::io::Builder::new()
                .wait(Duration::from_secs(10))
                .build();
            Ok(crate::proxy::Connected::new(Box::new(io), "test"))
        });

        let mock_handler: AnyOutboundHandler = Arc::new(mock_handler);

        let result = manager
            .url_test(
                mock_handler.clone(),
                "http://www.gstatic.com/generate_204",
                Some(Duration::from_secs(3)),
            )
            .map_err(|x| assert!(x.to_string().contains("timeout")))
            .await;

        assert!(result.is_err());
        assert!(!manager.alive(&mock_handler).await);
        assert_eq!(manager.last_delay(&mock_handler).await, None);
        assert_eq!(manager.delay_history(&mock_handler).await.len(), 1);
    }

    /// Backoff for a dead proxy is counted in checks that include it, not in
    /// checks of any group.
    #[tokio::test]
    async fn backoff_is_not_shortened_by_other_groups() {
        let manager =
            remote_content_manager::ProxyHealth::for_test(Arc::new(NoopResolver));
        let backoff = manager.backoff_rounds;
        let dead: Vec<AnyOutboundHandler> = vec![proxy("dead")];
        let other: Vec<AnyOutboundHandler> = vec![proxy("other")];
        let url = "http://www.gstatic.com/generate_204";
        let skipped = |r: &std::io::Result<_>| {
            r.as_ref().is_err_and(|e| e.to_string().contains("backoff"))
        };

        // Three failures put "dead" into backoff.
        for _ in 0..3 {
            let r = manager.check(&dead, url, None, false).await;
            assert!(!skipped(&r[0]));
        }
        // Another group's checks must not advance the backoff of "dead".
        for _ in 0..backoff * 2 {
            manager.check(&other, url, None, false).await;
        }
        for _ in 1..backoff {
            let r = manager.check(&dead, url, None, false).await;
            assert!(skipped(&r[0]), "dead proxy should still be in backoff");
        }
        // The `backoff_rounds`-th check that includes it tests it again.
        let r = manager.check(&dead, url, None, false).await;
        assert!(!skipped(&r[0]));
    }

    /// A proxy in several groups backs off for as many rounds as a proxy in
    /// one group: checks within `max_age` of each other are one round.
    #[tokio::test(start_paused = true)]
    async fn backoff_counts_one_round_for_groups_sharing_a_proxy() {
        let manager =
            remote_content_manager::ProxyHealth::for_test(Arc::new(NoopResolver));
        let backoff = manager.backoff_rounds;
        let dead: Vec<AnyOutboundHandler> = vec![proxy("dead")];
        let url = "http://www.gstatic.com/generate_204";
        let max_age = Duration::from_secs(60);
        let skipped = |r: &std::io::Result<_>| {
            r.as_ref().is_err_and(|e| e.to_string().contains("backoff"))
        };

        for _ in 0..3 {
            manager.check(&dead, url, None, false).await;
        }
        for _ in 1..backoff {
            tokio::time::advance(max_age * 2).await;
            // Two groups containing "dead" tick in the same round.
            for _ in 0..2 {
                let r = manager
                    .check_with_max_age(&dead, url, None, false, max_age)
                    .await;
                assert!(skipped(&r[0]), "dead proxy should still be in backoff");
            }
        }
        tokio::time::advance(max_age * 2).await;
        let r = manager
            .check_with_max_age(&dead, url, None, false, max_age)
            .await;
        assert!(!skipped(&r[0]));
    }

    #[tokio::test]
    async fn batched_health_lookups_match_single_ones() {
        let manager =
            remote_content_manager::ProxyHealth::for_test(Arc::new(NoopResolver));
        let proxies = ["up", "down", "unknown"].map(proxy);
        let [up, down, _] = &proxies;
        manager
            .report_delay(up, true, Duration::from_millis(100))
            .await;
        manager
            .report_delay(down, true, Duration::from_millis(50))
            .await;
        manager.report_delay(down, false, Duration::ZERO).await;
        let batch = manager.alive_and_last_delays(&proxies).await;
        assert_eq!(batch.len(), proxies.len());
        for (proxy, pair) in proxies.iter().zip(batch) {
            assert_eq!(manager.alive_and_last_delay(proxy).await, pair);
            let m = manager.health_metrics(proxy).await;
            assert_eq!(m.alive, manager.alive(proxy).await);
            assert_eq!(m.last_delay, manager.last_delay(proxy).await);
        }
    }

    #[tokio::test]
    async fn rtt_excludes_failed_tests() {
        let manager =
            remote_content_manager::ProxyHealth::for_test(Arc::new(NoopResolver));
        let [p, q] = &["p", "q"].map(proxy);
        manager
            .report_delay(p, true, Duration::from_millis(100))
            .await;
        manager.report_delay(p, false, Duration::ZERO).await;
        manager
            .report_delay(p, true, Duration::from_millis(300))
            .await;
        let metrics = manager.health_metrics(p).await;
        assert_eq!(metrics.rtt, Some(200.0));
        assert_eq!(metrics.packet_loss, Some(1.0 / 3.0));

        manager.report_delay(q, false, Duration::ZERO).await;
        assert_eq!(manager.health_metrics(q).await.rtt, None);
    }

    #[tokio::test]
    async fn concurrent_url_tests_share_one_request() {
        initialize();

        let server = MockServer::start();
        let mock = server.mock(|when, then| {
            when.method(GET).path("/generate_204");
            then.status(204).delay(Duration::from_millis(300));
        });
        let url = server.url("/generate_204");

        let mut mock_resolver = MockClashResolver::new();
        mock_resolver
            .expect_resolve()
            .returning(|_, _| Ok(Some(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST))));
        mock_resolver.expect_ipv6().return_const(false);
        let manager =
            remote_content_manager::ProxyHealth::for_test(Arc::new(mock_resolver));
        let handler: AnyOutboundHandler =
            Arc::new(direct::Handler::new(PROXY_DIRECT));

        let results = futures::future::join_all(
            (0..5).map(|_| manager.url_test(handler.clone(), &url, None)),
        )
        .await;
        assert!(results.iter().all(|r| r.is_ok()));
        mock.assert_calls(1);
        assert_eq!(manager.delay_history(&handler).await.len(), 1);

        // A finished test is reused only by checks that accept its age.
        let proxies = vec![handler];
        manager
            .check_with_max_age(&proxies, &url, None, false, Duration::from_secs(60))
            .await;
        mock.assert_calls(1);
        manager.check(&proxies, &url, None, false).await;
        mock.assert_calls(2);

        // Queued checks join the running test instead of each holding a permit.
        let mut manager = manager;
        manager.check_semaphore = Arc::new(tokio::sync::Semaphore::new(1));
        tokio::join!(
            manager.check(&proxies, &url, None, false),
            manager.check(&proxies, &url, None, false),
        );
        mock.assert_calls(3);

        // A replacement handler with the same name gets its own test.
        let replacement: AnyOutboundHandler =
            Arc::new(direct::Handler::new(PROXY_DIRECT));
        let (a, b) = tokio::join!(
            manager.url_test(proxies[0].clone(), &url, None),
            manager.url_test(replacement, &url, None),
        );
        assert!(a.is_ok() && b.is_ok());
        mock.assert_calls(5);
    }

    #[tokio::test]
    async fn overlapping_checks_count_one_failure() {
        let manager =
            remote_content_manager::ProxyHealth::for_test(Arc::new(NoopResolver));
        let mut handler = MockDummyOutboundHandler::new();
        handler.expect_name().return_const("dead".to_owned());
        handler
            .expect_proto()
            .return_const(crate::proxy::OutboundType::Direct);
        handler.expect_connect_stream().returning(|_, _| {
            let io = tokio_test::io::Builder::new()
                .wait(Duration::from_secs(10))
                .build();
            Ok(crate::proxy::Connected::new(Box::new(io), "test"))
        });
        let dead: Vec<AnyOutboundHandler> = vec![Arc::new(handler)];
        let url = "http://www.gstatic.com/generate_204";
        let timeout = Some(Duration::from_millis(200));

        let (a, b) = tokio::join!(
            manager.check(&dead, url, timeout, false),
            manager.check(&dead, url, timeout, false),
        );
        assert!(a[0].is_err() && b[0].is_err());
        let state = manager.proxy_state.read().await;
        assert_eq!(state.get(&dead[0]).map(|s| s.consecutive_failures), Some(1));
    }

    /// Connects after a delay to a server that never answers.
    #[derive(Debug)]
    struct SlowHandler(Duration);

    impl DialWithConnector for SlowHandler {}

    #[async_trait::async_trait]
    impl OutboundHandler for SlowHandler {
        fn name(&self) -> &str {
            "slow"
        }

        fn proto(&self) -> OutboundType {
            OutboundType::Direct
        }

        async fn support_udp(&self) -> bool {
            false
        }

        async fn connect_stream(
            &self,
            _sess: &Session,
            _resolver: ThreadSafeDNSResolver,
        ) -> std::io::Result<ConnectedStream> {
            tokio::time::sleep(self.0).await;
            let io = tokio_test::io::Builder::new()
                .wait(Duration::from_secs(60))
                .build();
            Ok(Connected::new(Box::new(io), "slow"))
        }

        async fn connect_datagram(
            &self,
            _sess: &Session,
            _resolver: ThreadSafeDNSResolver,
        ) -> std::io::Result<ConnectedDatagram> {
            Err(std::io::ErrorKind::Unsupported.into())
        }

        async fn support_connector(&self) -> ConnectorType {
            ConnectorType::None
        }
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_covers_the_whole_test() {
        initialize();
        let manager =
            remote_content_manager::ProxyHealth::for_test(Arc::new(NoopResolver));
        let timeout = Duration::from_secs(5);
        for url in ["http://example.com/", "https://example.com/"] {
            let slow = Arc::new(SlowHandler(Duration::from_secs(4)));
            let start = tokio::time::Instant::now();
            assert!(manager.url_test(slow, url, Some(timeout)).await.is_err());
            let elapsed = start.elapsed();
            assert!(
                elapsed >= timeout && elapsed < timeout + Duration::from_secs(1),
                "{url}: {elapsed:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn manual_tests_do_not_wait_for_automatic_ones() -> anyhow::Result<()> {
        let mut manager =
            remote_content_manager::ProxyHealth::for_test(Arc::new(NoopResolver));
        // Automatic tests stay queued.
        manager.check_semaphore = Arc::new(tokio::sync::Semaphore::new(0));
        let url = "http://example.com/";
        let proxies = vec![proxy("a"), proxy("b")];
        let automatic = manager.check(&proxies, url, None, false);
        tokio::pin!(automatic);
        assert!(futures::poll!(&mut automatic).is_pending());

        let limit = Duration::from_secs(1);
        tokio::time::timeout(limit, manager.check(&proxies, url, None, true))
            .await?;
        assert!(futures::poll!(&mut automatic).is_pending());
        Ok(())
    }
}
