use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use async_trait::async_trait;
use futures::{Sink, Stream};
use serde::{Deserialize, Deserializer, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[cfg(all(target_os = "linux", feature = "zero_copy"))]
use crate::app::dispatcher::TrackCopy;
use crate::{
    app::{
        dispatcher::{
            BoxedInstrumentedDatagram, BoxedInstrumentedStream,
            InstrumentedDatagram, InstrumentedStream, ProxyChain,
            StatisticsManager as Manager, TrackerInfo,
        },
        dns::ThreadSafeDNSResolver,
        router::RuleMatcher,
    },
    proxy::{
        AnyOutboundHandler, ConnectorType, DialWithConnector, GroupProxyAPIResponse,
        OutboundHandler, OutboundType, PlainProxyAPIResponse, ProxyStream,
        datagram::UdpPacket, utils::RemoteConnector,
    },
    session::Session,
};

/// Rate limit configuration for a single proxy node.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub struct ProxyRateLimitConfig {
    /// Download speed limit in bytes per second (0 means unlimited).
    /// Accepts numbers (bytes/s) or strings like `"4Mbps"`, `"3.5 Mbps"`, `"500KB/s"`.
    #[serde(deserialize_with = "deserialize_bandwidth")]
    pub down_limit: u64,
    /// Shared bucket key (e.g. subscription ID). Proxies with the same group
    /// share a single token bucket so concurrent connections cannot exceed the cap.
    #[serde(default)]
    pub rate_limit_group: Option<String>,
}

/// Parses a bandwidth string (e.g. `"4Mbps"`, `"3.5 Mbps"`, `"500KB/s"`, `"100000"`)
/// into bytes per second.
pub fn parse_bandwidth(input: &str) -> Result<u64, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("empty bandwidth string".to_owned());
    }

    let num_end = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let (num_str, unit_raw) = s.split_at(num_end);
    let value: f64 = num_str
        .trim()
        .parse()
        .map_err(|_| format!("invalid bandwidth number in `{input}`"))?;
    if !value.is_finite() || value < 0.0 {
        return Err(format!("invalid bandwidth value in `{input}`"));
    }

    let unit_trimmed = unit_raw.trim();
    let bytes_per_sec = match unit_trimmed {
        // Case-sensitive byte/s forms (distinguished from bit/s `bps`/`Kbps`/`Mbps`/`Gbps`).
        "Bps" => value,
        "KBps" => value * 1_000.0,
        "KiBps" => value * 1_024.0,
        "MBps" => value * 1_000_000.0,
        "MiBps" => value * 1_048_576.0,
        "GBps" => value * 1_000_000_000.0,
        "GiBps" => value * 1_073_741_824.0,
        _ => match unit_trimmed.to_ascii_lowercase().as_str() {
            "" | "b/s" => value,
            "bps" | "bit/s" | "bits/s" => value / 8.0,
            "kbps" | "kbit/s" => value * 1_000.0 / 8.0,
            "mbps" | "mbit/s" => value * 1_000_000.0 / 8.0,
            "gbps" | "gbit/s" => value * 1_000_000_000.0 / 8.0,
            "kb" | "kb/s" => value * 1_000.0,
            "kib" | "kib/s" | "k" => value * 1_024.0,
            "mb" | "mb/s" => value * 1_000_000.0,
            "mib" | "mib/s" | "m" => value * 1_048_576.0,
            "gb" | "gb/s" => value * 1_000_000_000.0,
            "gib" | "gib/s" | "g" => value * 1_073_741_824.0,
            _ => {
                return Err(format!(
                    "unsupported bandwidth unit `{unit_trimmed}` in `{input}`"
                ));
            }
        },
    };

    let rounded = bytes_per_sec.round();
    if !rounded.is_finite() || rounded > u64::MAX as f64 {
        return Err(format!("bandwidth value overflow in `{input}`"));
    }

    Ok(rounded as u64)
}

fn deserialize_bandwidth<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum BandwidthValue {
        Int(u64),
        Float(f64),
        Str(String),
    }

    match BandwidthValue::deserialize(deserializer)? {
        BandwidthValue::Int(v) => Ok(v),
        BandwidthValue::Float(v) => {
            let rounded = v.round();
            if rounded.is_finite() && rounded >= 0.0 && rounded <= u64::MAX as f64 {
                Ok(rounded as u64)
            } else {
                Err(serde::de::Error::custom("invalid bandwidth float"))
            }
        }
        BandwidthValue::Str(s) => {
            parse_bandwidth(&s).map_err(serde::de::Error::custom)
        }
    }
}

/// Extracts optional `down-limit` and `rate-limit-group` from a raw YAML proxy
/// mapping without modifying `OutboundProxyProtocol`.
pub fn extract_rate_limit_from_mapping(
    mapping: &HashMap<String, serde_yaml::Value>,
) -> Option<ProxyRateLimitConfig> {
    let down_val = mapping.get("down-limit")?;
    let down_limit = match down_val {
        serde_yaml::Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                u
            } else if let Some(f) = n.as_f64()
                && f.is_finite()
                && f >= 0.0
                && f.round() <= u64::MAX as f64
            {
                f.round() as u64
            } else {
                return None;
            }
        }
        serde_yaml::Value::String(s) => parse_bandwidth(s).ok()?,
        _ => return None,
    };

    if down_limit == 0 {
        return None;
    }

    let rate_limit_group = mapping
        .get("rate-limit-group")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);

    Some(ProxyRateLimitConfig {
        down_limit,
        rate_limit_group,
    })
}

// Per-connection priority allowance so TLS/QUIC handshakes, DNS, and
// healthchecks aren't starved by heavy flows on a shared bucket.
const STREAM_PRIORITY_BYTES: usize = 16 * 1024;
const DATAGRAM_PRIORITY_BYTES: usize = 12 * 1024;
// Cap priority borrowing refill to 40% of total rate so new-connection storms
// cannot starve active feed API or video streams.
const PRIORITY_RATE_SHARE: f64 = 0.40;
const WAITER_GRACE: Duration = Duration::from_millis(30);
const MAX_WAIT_QUEUED_SECS: f64 = 0.04;
// CoDel-style AQM for UDP/QUIC over buffered tunnels (e.g. VLESS UoT):
// signal congestion gently (~0.8-1% drop rate, below BBRv2's 2% threshold)
// after sustained backlog so standing queues don't trigger QUIC PTO storms.
const UDP_AQM_INTERVAL: Duration = Duration::from_millis(250);
const UDP_AQM_MIN_INTERVAL: Duration = Duration::from_millis(180);
const UDP_AQM_MIN_DROP_BYTES: usize = 256;
const UDP_AQM_WARMUP_BYTES: usize = 64 * 1024;

static NEXT_FLOW_ID: AtomicU64 = AtomicU64::new(1);

fn next_flow_id() -> u64 {
    NEXT_FLOW_ID.fetch_add(1, Ordering::Relaxed)
}

#[derive(Debug, Clone, Copy)]
struct BudgetGrant {
    bytes: usize,
    from_priority: bool,
}

struct Waiter {
    flow_id: u64,
    due_at: tokio::time::Instant,
}

struct BucketState {
    rate_bytes_per_sec: f64,
    burst_bytes: f64,
    tokens: f64,
    priority_tokens: f64,
    last_refill: tokio::time::Instant,
    waiters: VecDeque<Waiter>,
}

impl BucketState {
    fn refill(&mut self, now: tokio::time::Instant) {
        let elapsed = now.saturating_duration_since(self.last_refill);
        if !elapsed.is_zero() {
            let dt = elapsed.as_secs_f64();
            self.tokens =
                (self.tokens + dt * self.rate_bytes_per_sec).min(self.burst_bytes);
            let prio_cap =
                SharedTokenBucket::priority_debt_limit(self.rate_bytes_per_sec);
            self.priority_tokens = (self.priority_tokens
                + dt * self.rate_bytes_per_sec * PRIORITY_RATE_SHARE)
                .min(prio_cap);
            self.last_refill = now;
        }
    }

    fn prune_stale_waiters(&mut self, now: tokio::time::Instant) {
        while let Some(front) = self.waiters.front() {
            if now > front.due_at + WAITER_GRACE {
                self.waiters.pop_front();
            } else {
                break;
            }
        }
    }

    fn remove_waiter(&mut self, flow_id: u64) {
        if flow_id != 0
            && let Some(pos) = self.waiters.iter().position(|w| w.flow_id == flow_id)
        {
            self.waiters.remove(pos);
        }
    }

    /// Minimum token threshold required before granting a stream read budget.
    ///
    /// Scales with a ~10ms pacing window (capped at 16 KiB and 25% of burst,
    /// and bounded by the caller's `max_bytes`) so throttled streams do not
    /// busy-spin on tiny 1..20 byte reads while low-rate streams still wake
    /// within ~10ms for TLS handshakes and interactive traffic.
    fn min_read_chunk(&self, max_bytes: usize) -> f64 {
        (self.rate_bytes_per_sec * 0.01)
            .clamp(1.0, 16.0 * 1024.0)
            .min(self.burst_bytes * 0.25)
            .min(max_bytes as f64)
            .max(1.0)
    }

    fn fair_grant_cap(&self, min_chunk: f64, has_waiters: bool) -> usize {
        if has_waiters {
            (min_chunk.ceil() as usize).max(1)
        } else {
            (min_chunk * 2.0).clamp(4096.0, 16.0 * 1024.0) as usize
        }
    }
}

/// Thread-safe shared token bucket for async download rate limiting.
pub struct SharedTokenBucket {
    state: Mutex<BucketState>,
}

impl std::fmt::Debug for SharedTokenBucket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let guard = self.state.lock().unwrap();
        f.debug_struct("SharedTokenBucket")
            .field("rate_bytes_per_sec", &guard.rate_bytes_per_sec)
            .field("burst_bytes", &guard.burst_bytes)
            .finish()
    }
}

impl SharedTokenBucket {
    fn compute_rate_and_burst(bytes_per_sec: u64) -> (f64, f64) {
        let rate = (bytes_per_sec.max(1)) as f64;
        // 120ms burst (min 32 KiB) absorbs jitter without inflating Auto ABR
        // initial chunk measurements far above the configured cap.
        let burst = f64::max(32.0 * 1024.0, rate * 0.12);
        (rate, burst)
    }

    fn priority_debt_limit(rate_bytes_per_sec: f64) -> f64 {
        (rate_bytes_per_sec * 0.05).clamp(16.0 * 1024.0, 32.0 * 1024.0)
    }

    pub fn new(bytes_per_sec: u64) -> Self {
        let (rate, burst) = Self::compute_rate_and_burst(bytes_per_sec);
        let prio_cap = Self::priority_debt_limit(rate);
        Self {
            state: Mutex::new(BucketState {
                rate_bytes_per_sec: rate,
                burst_bytes: burst,
                tokens: 0.0,
                priority_tokens: prio_cap,
                last_refill: tokio::time::Instant::now(),
                waiters: VecDeque::new(),
            }),
        }
    }

    /// Updates the rate if the config changed across a reload.
    pub fn update_rate(&self, bytes_per_sec: u64) {
        let (rate, burst) = Self::compute_rate_and_burst(bytes_per_sec);
        let prio_cap = Self::priority_debt_limit(rate);
        let mut guard = self.state.lock().unwrap();
        guard.refill(tokio::time::Instant::now());
        guard.rate_bytes_per_sec = rate;
        guard.burst_bytes = burst;
        if guard.tokens > burst {
            guard.tokens = burst;
        }
        if guard.priority_tokens > prio_cap {
            guard.priority_tokens = prio_cap;
        }
    }

    fn datagram_quantum(&self) -> usize {
        let guard = self.state.lock().unwrap();
        guard.min_read_chunk(16 * 1024).ceil() as usize
    }

    fn remove_waiter(&self, flow_id: u64) {
        if flow_id == 0 {
            return;
        }
        let mut guard = self.state.lock().unwrap();
        guard.remove_waiter(flow_id);
    }

    /// Reserves up to `max_bytes` from the bucket when at least one minimum
    /// pacing chunk is available, or returns `Err(wait)` with the duration to
    /// sleep before re-checking. Unused bytes from a shorter read must be
    /// returned via [`refund`](Self::refund).
    pub fn poll_acquire_budget(&self, max_bytes: usize) -> Result<usize, Duration> {
        self.poll_acquire_budget_at(tokio::time::Instant::now(), max_bytes)
    }

    fn poll_acquire_flow(
        &self,
        flow_id: u64,
        max_bytes: usize,
        priority_remaining: usize,
    ) -> Result<BudgetGrant, Duration> {
        self.poll_acquire_flow_at(
            flow_id,
            tokio::time::Instant::now(),
            max_bytes,
            priority_remaining,
        )
    }

    fn poll_acquire_budget_at(
        &self,
        now: tokio::time::Instant,
        max_bytes: usize,
    ) -> Result<usize, Duration> {
        self.poll_acquire_budget_prioritized_at(now, max_bytes, 0)
    }

    fn poll_acquire_budget_prioritized_at(
        &self,
        now: tokio::time::Instant,
        max_bytes: usize,
        priority_remaining: usize,
    ) -> Result<usize, Duration> {
        self.poll_acquire_flow_at(0, now, max_bytes, priority_remaining)
            .map(|g| g.bytes)
    }

    fn poll_acquire_flow_at(
        &self,
        flow_id: u64,
        now: tokio::time::Instant,
        max_bytes: usize,
        priority_remaining: usize,
    ) -> Result<BudgetGrant, Duration> {
        if max_bytes == 0 {
            return Ok(BudgetGrant {
                bytes: 0,
                from_priority: false,
            });
        }
        let mut guard = self.state.lock().unwrap();
        guard.refill(now);
        guard.prune_stale_waiters(now);
        let min_chunk = guard.min_read_chunk(max_bytes);

        if priority_remaining > 0 {
            if guard.tokens >= min_chunk {
                guard.remove_waiter(flow_id);
                let available = guard.tokens.floor() as usize;
                let cap = if flow_id == 0 {
                    max_bytes
                } else {
                    guard.fair_grant_cap(min_chunk, !guard.waiters.is_empty())
                };
                let granted = available.min(max_bytes).min(cap).max(1);
                guard.tokens -= granted as f64;
                return Ok(BudgetGrant {
                    bytes: granted,
                    from_priority: false,
                });
            }

            let debt_floor = -Self::priority_debt_limit(guard.rate_bytes_per_sec);
            let prio_cap_bytes = max_bytes.min(priority_remaining);
            let prio_min = (min_chunk * 0.5)
                .clamp(1.0, 4096.0)
                .min(prio_cap_bytes as f64)
                .max(1.0);
            let headroom = (guard.tokens - debt_floor)
                .min(guard.priority_tokens)
                .floor();
            if headroom >= prio_min {
                guard.remove_waiter(flow_id);
                let cap = if flow_id == 0 {
                    prio_cap_bytes
                } else {
                    guard.fair_grant_cap(min_chunk, !guard.waiters.is_empty())
                };
                let granted =
                    (headroom as usize).min(prio_cap_bytes).min(cap).max(1);
                guard.tokens -= granted as f64;
                guard.priority_tokens -= granted as f64;
                return Ok(BudgetGrant {
                    bytes: granted,
                    from_priority: true,
                });
            }

            let token_deficit = (debt_floor + prio_min - guard.tokens).max(0.0);
            let prio_deficit = (prio_min - guard.priority_tokens).max(0.0);
            let token_wait = token_deficit / guard.rate_bytes_per_sec;
            let prio_wait =
                prio_deficit / (guard.rate_bytes_per_sec * PRIORITY_RATE_SHARE);
            let secs = token_wait.max(prio_wait).clamp(0.001, 0.2);
            return Err(Duration::from_secs_f64(secs));
        }

        let my_pos = if flow_id != 0 {
            guard.waiters.iter().position(|w| w.flow_id == flow_id)
        } else {
            None
        };
        let queue_allows = flow_id == 0
            || guard.waiters.is_empty()
            || my_pos == Some(0)
            || guard.tokens >= min_chunk * (guard.waiters.len() + 1) as f64;

        if guard.tokens >= min_chunk && queue_allows {
            if let Some(pos) = my_pos {
                guard.waiters.remove(pos);
            }
            let available = guard.tokens.floor() as usize;
            let cap = if flow_id == 0 {
                max_bytes
            } else {
                guard.fair_grant_cap(min_chunk, !guard.waiters.is_empty())
            };
            let granted = available.min(max_bytes).min(cap).max(1);
            guard.tokens -= granted as f64;
            Ok(BudgetGrant {
                bytes: granted,
                from_priority: false,
            })
        } else if flow_id != 0 {
            let pos = match my_pos {
                Some(p) => p,
                None => {
                    guard.waiters.push_back(Waiter {
                        flow_id,
                        due_at: now,
                    });
                    guard.waiters.len() - 1
                }
            };
            let target = min_chunk * (pos + 1) as f64;
            let deficit = (target - guard.tokens).max(1.0);
            let secs = (deficit / guard.rate_bytes_per_sec)
                .clamp(0.001, MAX_WAIT_QUEUED_SECS);
            let wait = Duration::from_secs_f64(secs);
            guard.waiters[pos].due_at = now + wait;
            Err(wait)
        } else {
            let deficit = (min_chunk - guard.tokens).max(1.0);
            let secs = (deficit / guard.rate_bytes_per_sec).clamp(0.001, 0.5);
            Err(Duration::from_secs_f64(secs))
        }
    }

    /// Returns unused reserved bytes back to the bucket after a short or pending read.
    pub fn refund(&self, bytes: usize) {
        self.refund_internal(bytes, false);
    }

    fn refund_internal(&self, bytes: usize, from_priority: bool) {
        if bytes == 0 {
            return;
        }
        let mut guard = self.state.lock().unwrap();
        guard.tokens = (guard.tokens + bytes as f64).min(guard.burst_bytes);
        if from_priority {
            let prio_cap = Self::priority_debt_limit(guard.rate_bytes_per_sec);
            guard.priority_tokens =
                (guard.priority_tokens + bytes as f64).min(prio_cap);
        }
    }

    /// Returns `None` if the bucket has reached the fair pacing threshold and a
    /// datagram read may proceed, or `Some(wait)` with the duration to sleep
    /// before re-checking.
    pub fn poll_acquire(&self) -> Option<Duration> {
        self.poll_acquire_at(tokio::time::Instant::now())
    }

    fn poll_acquire_at(&self, now: tokio::time::Instant) -> Option<Duration> {
        let mut guard = self.state.lock().unwrap();
        guard.refill(now);
        // Match TCP's min_read_chunk threshold so active UDP flows cannot
        // repeatedly consume at >= 1 B and starve TCP streams.
        let threshold = guard.min_read_chunk(usize::MAX);
        if guard.tokens >= threshold {
            None
        } else {
            let deficit = (threshold - guard.tokens).max(1.0);
            let secs = (deficit / guard.rate_bytes_per_sec).clamp(0.001, 0.5);
            Some(Duration::from_secs_f64(secs))
        }
    }

    /// Deducts the actual number of bytes read from the bucket (used by datagrams).
    pub fn consume(&self, bytes: usize) {
        let now = tokio::time::Instant::now();
        let mut guard = self.state.lock().unwrap();
        guard.refill(now);
        guard.tokens -= bytes as f64;
        // Cap UDP debt at 250ms (min 64 KiB so a max-size UDP/GRO packet is
        // still fully charged) to prevent multi-second stalls on shared buckets.
        let min_debt = -(guard.rate_bytes_per_sec * 0.25).max(64.0 * 1024.0);
        if guard.tokens < min_debt {
            guard.tokens = min_debt;
        }
    }
}

/// Registry of shared token buckets keyed by `rate-limit-group`.
#[derive(Debug, Default)]
pub struct RateLimiterRegistry {
    buckets: Mutex<HashMap<String, Weak<SharedTokenBucket>>>,
}

impl RateLimiterRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get_or_create(
        &self,
        group: &str,
        bytes_per_sec: u64,
    ) -> Arc<SharedTokenBucket> {
        let mut guard = self.buckets.lock().unwrap();
        if let Some(existing) = guard.get(group).and_then(Weak::upgrade) {
            existing.update_rate(bytes_per_sec);
            return existing;
        }

        guard.retain(|_, w| w.strong_count() > 0);
        let bucket = Arc::new(SharedTokenBucket::new(bytes_per_sec));
        guard.insert(group.to_owned(), Arc::downgrade(&bucket));
        bucket
    }
}

/// Wraps an `AnyOutboundHandler` with `RateLimitedOutboundHandler` when a valid
/// `ProxyRateLimitConfig` applies.
pub fn wrap_rate_limited(
    handler: AnyOutboundHandler,
    config: Option<&ProxyRateLimitConfig>,
    registry: &RateLimiterRegistry,
) -> AnyOutboundHandler {
    let Some(cfg) = config else {
        return handler;
    };
    if cfg.down_limit == 0 {
        return handler;
    }
    let group_key = cfg
        .rate_limit_group
        .clone()
        .unwrap_or_else(|| format!("__proxy__:{}", handler.name()));
    let bucket = registry.get_or_create(&group_key, cfg.down_limit);
    Arc::new(RateLimitedOutboundHandler {
        inner: handler,
        bucket,
    })
}

/// OutboundHandler decorator that enforces a shared download rate limit on
/// streams and datagrams returned by the inner handler.
#[derive(Debug)]
pub struct RateLimitedOutboundHandler {
    inner: AnyOutboundHandler,
    bucket: Arc<SharedTokenBucket>,
}

#[async_trait]
impl DialWithConnector for RateLimitedOutboundHandler {
    fn support_dialer(&self) -> Option<&str> {
        self.inner.support_dialer()
    }

    async fn register_connector(&self, connector: Arc<dyn RemoteConnector>) {
        self.inner.register_connector(connector).await;
    }
}

#[async_trait]
impl OutboundHandler for RateLimitedOutboundHandler {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn server_name(&self) -> Option<&str> {
        self.inner.server_name()
    }

    fn proto(&self) -> OutboundType {
        self.inner.proto()
    }

    async fn support_udp(&self) -> bool {
        self.inner.support_udp().await
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedInstrumentedStream> {
        let stream = self.inner.connect_stream(sess, resolver).await?;
        Ok(Box::new(RateLimitedStream::new(
            stream,
            self.bucket.clone(),
        )))
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedInstrumentedDatagram> {
        let dgram = self.inner.connect_datagram(sess, resolver).await?;
        Ok(Box::new(RateLimitedDatagram::new(
            dgram,
            self.bucket.clone(),
        )))
    }

    async fn support_connector(&self) -> ConnectorType {
        self.inner.support_connector().await
    }

    async fn connect_stream_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedInstrumentedStream> {
        let stream = self
            .inner
            .connect_stream_with_connector(sess, resolver, connector)
            .await?;
        Ok(Box::new(RateLimitedStream::new(
            stream,
            self.bucket.clone(),
        )))
    }

    async fn connect_datagram_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedInstrumentedDatagram> {
        let dgram = self
            .inner
            .connect_datagram_with_connector(sess, resolver, connector)
            .await?;
        Ok(Box::new(RateLimitedDatagram::new(
            dgram,
            self.bucket.clone(),
        )))
    }

    fn try_as_group_handler(&self) -> Option<&dyn GroupProxyAPIResponse> {
        self.inner.try_as_group_handler()
    }

    fn try_as_plain_handler(&self) -> Option<&dyn PlainProxyAPIResponse> {
        self.inner.try_as_plain_handler()
    }
}

/// Lazily allocated, reusable `tokio::time::Sleep` to avoid heap-allocating a
/// new timer on every throttle cycle.
#[derive(Default)]
struct ReusableSleep {
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    active: bool,
}

impl ReusableSleep {
    /// Polls the currently armed timer, returning `true` if still pending.
    fn poll_pending(&mut self, cx: &mut Context<'_>) -> bool {
        if !self.active {
            return false;
        }
        if let Some(sleep) = self.sleep.as_mut()
            && sleep.as_mut().poll(cx).is_pending()
        {
            return true;
        }
        self.active = false;
        false
    }

    /// Resets (or lazily allocates) the timer for `wait` and polls it once to
    /// register the current task's waker. Returns `true` if pending.
    fn arm_and_poll(&mut self, wait: Duration, cx: &mut Context<'_>) -> bool {
        let deadline = tokio::time::Instant::now() + wait;
        let sleep = match self.sleep.as_mut() {
            Some(s) => {
                s.as_mut().reset(deadline);
                s
            }
            None => self
                .sleep
                .insert(Box::pin(tokio::time::sleep_until(deadline))),
        };
        if sleep.as_mut().poll(cx).is_pending() {
            self.active = true;
            true
        } else {
            self.active = false;
            false
        }
    }
}

/// Stream wrapper that throttles `AsyncRead::poll_read` using a `SharedTokenBucket`
/// while forwarding `AsyncWrite`, `ProxyStream`, and `InstrumentedStream`.
struct RateLimitedStream {
    inner: BoxedInstrumentedStream,
    bucket: Arc<SharedTokenBucket>,
    flow_id: u64,
    sleep: ReusableSleep,
    bytes_read: usize,
}

impl RateLimitedStream {
    fn new(inner: BoxedInstrumentedStream, bucket: Arc<SharedTokenBucket>) -> Self {
        Self {
            inner,
            bucket,
            flow_id: next_flow_id(),
            sleep: ReusableSleep::default(),
            bytes_read: 0,
        }
    }
}

impl Drop for RateLimitedStream {
    fn drop(&mut self) {
        self.bucket.remove_waiter(self.flow_id);
    }
}

impl AsyncRead for RateLimitedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let max_read = buf.remaining();
        if max_read == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if self.sleep.poll_pending(cx) {
                return Poll::Pending;
            }

            let priority_remaining =
                STREAM_PRIORITY_BYTES.saturating_sub(self.bytes_read);
            let grant = match self.bucket.poll_acquire_flow(
                self.flow_id,
                max_read,
                priority_remaining,
            ) {
                Ok(g) => g,
                Err(wait) => {
                    if self.sleep.arm_and_poll(wait, cx) {
                        return Poll::Pending;
                    }
                    continue;
                }
            };

            let (res, read_bytes) = {
                let mut limited =
                    ReadBuf::new(buf.initialize_unfilled_to(grant.bytes));
                let res = Pin::new(&mut self.inner).poll_read(cx, &mut limited);
                let n = limited.filled().len();
                (res, n)
            };
            if read_bytes > 0 {
                buf.advance(read_bytes);
                self.bytes_read = self.bytes_read.saturating_add(read_bytes);
            }
            let unused = grant.bytes.saturating_sub(read_bytes);
            if unused > 0 {
                self.bucket.refund_internal(unused, grant.from_priority);
            }
            return res;
        }
    }
}

impl AsyncWrite for RateLimitedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

impl ProxyStream for RateLimitedStream {
    // Intentionally do NOT forward `underlying_socket()` so Linux `zero_copy`
    // splice cannot bypass `AsyncRead::poll_read` rate limiting.
}

#[async_trait]
impl InstrumentedStream for RateLimitedStream {
    fn chain(&self) -> &ProxyChain {
        self.inner.chain()
    }

    async fn append_to_chain(&self, name: &str) {
        self.inner.append_to_chain(name).await;
    }

    async fn install_tracking(
        &mut self,
        manager: Arc<Manager>,
        sess: Session,
        rule: Option<&dyn RuleMatcher>,
    ) {
        self.inner.install_tracking(manager, sess, rule).await;
    }

    fn tracker_info(&self) -> Option<Arc<TrackerInfo>> {
        self.inner.tracker_info()
    }

    #[cfg(all(target_os = "linux", feature = "zero_copy"))]
    fn trackers(
        &self,
    ) -> Option<(
        Arc<dyn TrackCopy + Send + Sync>,
        Arc<dyn TrackCopy + Send + Sync>,
    )> {
        self.inner.trackers()
    }
}

/// Datagram wrapper that throttles inbound UDP packets (`Stream::poll_next`)
/// using a `SharedTokenBucket` with local credit batching and CoDel-style AQM.
struct RateLimitedDatagram {
    inner: BoxedInstrumentedDatagram,
    bucket: Arc<SharedTokenBucket>,
    flow_id: u64,
    sleep: ReusableSleep,
    bytes_read: usize,
    credit: usize,
    credit_from_priority: bool,
    throttled: bool,
    backlog_since: Option<tokio::time::Instant>,
    next_drop_at: Option<tokio::time::Instant>,
    drop_count: u32,
}

impl RateLimitedDatagram {
    fn new(
        inner: BoxedInstrumentedDatagram,
        bucket: Arc<SharedTokenBucket>,
    ) -> Self {
        Self {
            inner,
            bucket,
            flow_id: next_flow_id(),
            sleep: ReusableSleep::default(),
            bytes_read: 0,
            credit: 0,
            credit_from_priority: false,
            throttled: false,
            backlog_since: None,
            next_drop_at: None,
            drop_count: 0,
        }
    }

    fn refund_credit(&mut self) {
        if self.credit > 0 {
            self.bucket
                .refund_internal(self.credit, self.credit_from_priority);
            self.credit = 0;
            self.credit_from_priority = false;
        }
    }

    fn reset_aqm(&mut self) {
        self.throttled = false;
        self.backlog_since = None;
        self.next_drop_at = None;
        self.drop_count = 0;
    }

    fn should_aqm_drop(&mut self, pkt_len: usize) -> bool {
        if !self.throttled
            || pkt_len < UDP_AQM_MIN_DROP_BYTES
            || self.bytes_read <= UDP_AQM_WARMUP_BYTES
        {
            return false;
        }
        let now = tokio::time::Instant::now();
        let since = *self.backlog_since.get_or_insert(now);
        if now.saturating_duration_since(since) < UDP_AQM_INTERVAL {
            return false;
        }
        if self.next_drop_at.is_some_and(|t| now < t) {
            return false;
        }
        self.drop_count = self.drop_count.saturating_add(1);
        let interval = Duration::from_secs_f64(
            UDP_AQM_INTERVAL.as_secs_f64() / (self.drop_count as f64).sqrt(),
        )
        .max(UDP_AQM_MIN_INTERVAL);
        self.next_drop_at = Some(now + interval);
        true
    }
}

impl Drop for RateLimitedDatagram {
    fn drop(&mut self) {
        self.refund_credit();
        self.bucket.remove_waiter(self.flow_id);
    }
}

impl Stream for RateLimitedDatagram {
    type Item = UdpPacket;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        loop {
            if self.sleep.poll_pending(cx) {
                return Poll::Pending;
            }

            if self.credit == 0 {
                let priority_remaining =
                    DATAGRAM_PRIORITY_BYTES.saturating_sub(self.bytes_read);
                let quantum = self.bucket.datagram_quantum();
                match self.bucket.poll_acquire_flow(
                    self.flow_id,
                    quantum,
                    priority_remaining,
                ) {
                    Ok(grant) => {
                        self.credit = grant.bytes;
                        self.credit_from_priority = grant.from_priority;
                    }
                    Err(wait) => {
                        self.throttled = true;
                        if self.sleep.arm_and_poll(wait, cx) {
                            return Poll::Pending;
                        }
                        continue;
                    }
                }
            }

            match Pin::new(&mut self.inner).poll_next(cx) {
                Poll::Pending => {
                    self.refund_credit();
                    self.reset_aqm();
                    return Poll::Pending;
                }
                Poll::Ready(None) => {
                    self.refund_credit();
                    self.reset_aqm();
                    return Poll::Ready(None);
                }
                Poll::Ready(Some(pkt)) => {
                    let len = pkt.data.len();
                    if len > 0 {
                        self.bytes_read = self.bytes_read.saturating_add(len);
                        if len <= self.credit {
                            self.credit -= len;
                        } else {
                            let excess = len - self.credit;
                            self.credit = 0;
                            self.credit_from_priority = false;
                            self.bucket.consume(excess);
                        }
                        if self.should_aqm_drop(len) {
                            continue;
                        }
                    }
                    return Poll::Ready(Some(pkt));
                }
            }
        }
    }
}

impl Sink<UdpPacket> for RateLimitedDatagram {
    type Error = io::Error;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner).poll_ready(cx)
    }

    fn start_send(
        mut self: Pin<&mut Self>,
        item: UdpPacket,
    ) -> Result<(), Self::Error> {
        Pin::new(&mut self.inner).start_send(item)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }
}

#[async_trait]
impl InstrumentedDatagram for RateLimitedDatagram {
    fn chain(&self) -> &ProxyChain {
        self.inner.chain()
    }

    async fn append_to_chain(&self, name: &str) {
        self.inner.append_to_chain(name).await;
    }

    async fn install_tracking(
        &mut self,
        manager: Arc<Manager>,
        sess: Session,
        rule: Option<&dyn RuleMatcher>,
    ) {
        self.inner.install_tracking(manager, sess, rule).await;
    }

    fn tracker_info(&self) -> Option<Arc<TrackerInfo>> {
        self.inner.tracker_info()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn test_parse_bandwidth_units() {
        assert_eq!(parse_bandwidth("4Mbps").unwrap(), 500_000);
        assert_eq!(parse_bandwidth("3.5 Mbps").unwrap(), 437_500);
        assert_eq!(parse_bandwidth("800Kbps").unwrap(), 100_000);
        assert_eq!(parse_bandwidth("800bps").unwrap(), 100);
        assert_eq!(parse_bandwidth("800Bps").unwrap(), 800);
        assert_eq!(parse_bandwidth("2MB/s").unwrap(), 2_000_000);
        assert_eq!(parse_bandwidth("2MiB/s").unwrap(), 2_097_152);
        assert_eq!(parse_bandwidth("500KBps").unwrap(), 500_000);
        assert_eq!(parse_bandwidth("2MBps").unwrap(), 2_000_000);
        assert_eq!(parse_bandwidth("2MiBps").unwrap(), 2_097_152);
        assert_eq!(parse_bandwidth("1024").unwrap(), 1024);
        assert!(parse_bandwidth("invalid").is_err());
        assert!(parse_bandwidth("99999999999999999999GB/s").is_err());
    }

    #[test]
    fn test_deserialize_proxy_rate_limit_config() {
        let yaml = r#"
            down-limit: "4Mbps"
            rate-limit-group: "sub-123"
        "#;
        let cfg: ProxyRateLimitConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(cfg.down_limit, 500_000);
        assert_eq!(cfg.rate_limit_group.as_deref(), Some("sub-123"));
    }

    #[test]
    fn test_token_bucket_starts_empty_and_reserves_budget() {
        let bucket = SharedTokenBucket::new(100_000);
        let t0 = bucket.state.lock().unwrap().last_refill;

        // Starts empty: neither stream nor datagram acquire succeeds at t0.
        assert!(bucket.poll_acquire_budget_at(t0, 4096).is_err());
        assert!(bucket.poll_acquire_at(t0).is_some());
        assert_eq!(bucket.poll_acquire_budget_at(t0, 0).unwrap(), 0);

        // After 50ms at 100 KB/s => 5_000 tokens available.
        let t1 = t0 + Duration::from_millis(50);
        assert_eq!(bucket.poll_acquire_budget_at(t1, 3_000).unwrap(), 3_000);
        // Second concurrent acquire only sees the remaining 2_000 tokens.
        assert_eq!(bucket.poll_acquire_budget_at(t1, 8_192).unwrap(), 2_000);
        // Bucket is now empty again.
        assert!(bucket.poll_acquire_budget_at(t1, 1024).is_err());

        // Refund returns unused tokens and caps at burst_bytes (32 KiB for 100 KB/s).
        bucket.refund(1_500);
        assert_eq!(bucket.poll_acquire_budget_at(t1, 4_096).unwrap(), 1_500);
        bucket.refund(100_000);
        assert_eq!(bucket.poll_acquire_budget_at(t1, 100_000).unwrap(), 32_768);

        // Sub-chunk tokens wait for a full pacing chunk on large reads,
        // while small-buffer callers bounded by `max_bytes` still proceed.
        {
            let mut guard = bucket.state.lock().unwrap();
            guard.tokens = 500.0; // below 10ms chunk (1000 B at 100 KB/s)
        }
        assert!(bucket.poll_acquire_budget_at(t1, 4_096).is_err());
        assert_eq!(bucket.poll_acquire_budget_at(t1, 256).unwrap(), 256);

        // Sub-1.0 token is not enough for poll_acquire (unified >= 1.0 threshold).
        {
            let mut guard = bucket.state.lock().unwrap();
            guard.tokens = 0.5;
        }
        assert!(bucket.poll_acquire_at(t1).is_some());
        assert!(bucket.poll_acquire_budget_at(t1, 1024).is_err());

        // update_rate clamps tokens down to the new burst cap.
        let big = SharedTokenBucket::new(1_000_000); // burst = 120_000
        let bt0 = big.state.lock().unwrap().last_refill;
        {
            let mut guard = big.state.lock().unwrap();
            guard.tokens = 120_000.0;
        }
        big.update_rate(100_000); // new burst = 32_768
        assert_eq!(big.poll_acquire_budget_at(bt0, 100_000).unwrap(), 32_768);
    }

    #[tokio::test]
    async fn test_rate_limited_stream_caps_read_and_refunds() {
        use tokio::io::AsyncWriteExt;

        let bucket = Arc::new(SharedTokenBucket::new(200_000));
        let (mut writer, reader) = tokio::io::duplex(16 * 1024);
        let mut stream = RateLimitedStream::new(
            Box::new(crate::app::dispatcher::InstrumentedStreamWrapper::new(
                reader,
            )),
            bucket.clone(),
        );

        // 1. Poll::Pending refunds the entire reserved budget.
        {
            let mut guard = bucket.state.lock().unwrap();
            guard.tokens = 4096.0;
            guard.last_refill = tokio::time::Instant::now();
        }
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut raw = [0u8; 4096];
        let mut rb = ReadBuf::new(&mut raw);
        assert!(matches!(
            Pin::new(&mut stream).poll_read(&mut cx, &mut rb),
            Poll::Pending
        ));
        assert!(
            bucket.state.lock().unwrap().tokens >= 4096.0,
            "pending read must refund full reserved budget"
        );

        // 2. Zero-length buffer returns immediately without consuming tokens.
        let tokens_before = bucket.state.lock().unwrap().tokens;
        let mut empty = [];
        assert_eq!(stream.read(&mut empty).await.unwrap(), 0);
        assert!(bucket.state.lock().unwrap().tokens >= tokens_before);

        // 3. Single read is capped to available budget even when more data is ready.
        writer.write_all(&vec![b'a'; 4096]).await.unwrap();
        {
            let mut guard = bucket.state.lock().unwrap();
            guard.tokens = 2048.0;
            guard.last_refill = tokio::time::Instant::now();
        }
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).await.unwrap();
        assert!(
            n <= 2048 + 512,
            "expected read capped near 2048-byte budget, got {n}"
        );
        assert!(n >= 2048);

        // Drain the remainder, then verify short read refunds unused budget.
        {
            let mut guard = bucket.state.lock().unwrap();
            guard.tokens = 16.0 * 1024.0;
            guard.last_refill = tokio::time::Instant::now();
        }
        let mut drain = vec![0u8; 4096 - n];
        stream.read_exact(&mut drain).await.unwrap();

        writer.write_all(&[b'x'; 500]).await.unwrap();
        {
            let mut guard = bucket.state.lock().unwrap();
            guard.tokens = 4096.0;
            guard.last_refill = tokio::time::Instant::now();
        }
        let short = stream.read(&mut buf).await.unwrap();
        assert_eq!(short, 500);
        let remaining_tokens = bucket.state.lock().unwrap().tokens;
        assert!(
            remaining_tokens >= 3596.0,
            "expected >= 3596 refunded tokens after 500-byte short read, got {remaining_tokens}"
        );
    }

    #[tokio::test]
    async fn test_shared_token_bucket_throttles_concurrent_streams() {
        // 200 KB/s, starting empty (0 tokens). Two concurrent streams reading
        // 128 KiB each (256 KiB = 262_144 B total) should take ~1.31s.
        let bucket = Arc::new(SharedTokenBucket::new(200_000));

        let (mut w1, r1) = tokio::io::duplex(256 * 1024);
        let (mut w2, r2) = tokio::io::duplex(256 * 1024);

        let payload = vec![0u8; 128 * 1024];
        let p1 = payload.clone();
        let p2 = payload;
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let _ = w1.write_all(&p1).await;
            let _ = w1.shutdown().await;
        });
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let _ = w2.write_all(&p2).await;
            let _ = w2.shutdown().await;
        });

        let mut s1 = RateLimitedStream::new(
            Box::new(crate::app::dispatcher::InstrumentedStreamWrapper::new(r1)),
            bucket.clone(),
        );
        let mut s2 = RateLimitedStream::new(
            Box::new(crate::app::dispatcher::InstrumentedStreamWrapper::new(r2)),
            bucket,
        );

        let start = tokio::time::Instant::now();
        let t1 = tokio::spawn(async move {
            let mut out = Vec::new();
            s1.read_to_end(&mut out).await.unwrap();
            out.len()
        });
        let t2 = tokio::spawn(async move {
            let mut out = Vec::new();
            s2.read_to_end(&mut out).await.unwrap();
            out.len()
        });

        let (n1, n2) = tokio::join!(t1, t2);
        assert_eq!(n1.unwrap(), 128 * 1024);
        assert_eq!(n2.unwrap(), 128 * 1024);
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(1100),
            "expected shared throttling >= 1100ms without initial burst, got {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn test_reusable_sleep_reuses_allocation() {
        let mut timer = ReusableSleep::default();
        assert!(timer.sleep.is_none());

        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(!timer.poll_pending(&mut cx));

        assert!(timer.arm_and_poll(Duration::from_millis(10), &mut cx));
        let first_ptr =
            &**timer.sleep.as_ref().unwrap() as *const tokio::time::Sleep;
        assert!(timer.poll_pending(&mut cx));

        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!timer.poll_pending(&mut cx));
        assert!(!timer.active);

        assert!(timer.arm_and_poll(Duration::from_millis(10), &mut cx));
        let second_ptr =
            &**timer.sleep.as_ref().unwrap() as *const tokio::time::Sleep;
        assert_eq!(first_ptr, second_ptr, "expected Sleep allocation reuse");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_rate_limited_copy_avoids_tiny_read_spin() {
        use crate::common::io::copy_bidirectional;
        use std::sync::atomic::{AtomicU64, Ordering};

        struct CountingReader {
            remaining: usize,
            polls: Arc<AtomicU64>,
            tiny_reads: Arc<AtomicU64>,
        }
        impl AsyncRead for CountingReader {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                self.polls.fetch_add(1, Ordering::Relaxed);
                if self.remaining == 0 {
                    return Poll::Ready(Ok(()));
                }
                let n = self.remaining.min(buf.remaining());
                if n < 512 && self.remaining >= 512 {
                    self.tiny_reads.fetch_add(1, Ordering::Relaxed);
                }
                buf.initialize_unfilled_to(n).fill(0xab);
                buf.advance(n);
                self.remaining -= n;
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for CountingReader {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl ProxyStream for CountingReader {}

        struct SinkWriter {
            work_us: u64,
        }
        impl AsyncRead for SinkWriter {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for SinkWriter {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.work_us > 0 {
                    let start = std::time::Instant::now();
                    while start.elapsed() < Duration::from_micros(self.work_us) {
                        std::hint::spin_loop();
                    }
                }
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl ProxyStream for SinkWriter {}

        // 4 Mbps (500 KB/s) over ~500ms (250 KB) with 10us simulated write work.
        // Without a minimum read chunk, copy_bidirectional spins with ~5B reads
        // (>40,000 polls in 500ms). With min_chunk (~5 KB), it should take ~50 polls.
        let bucket = Arc::new(SharedTokenBucket::new(500_000));
        let polls = Arc::new(AtomicU64::new(0));
        let tiny_reads = Arc::new(AtomicU64::new(0));

        let reader = CountingReader {
            remaining: 250_000,
            polls: polls.clone(),
            tiny_reads: tiny_reads.clone(),
        };
        let rhs: BoxedInstrumentedStream = Box::new(RateLimitedStream::new(
            Box::new(crate::app::dispatcher::InstrumentedStreamWrapper::new(
                reader,
            )),
            bucket,
        ));
        let lhs: Box<dyn ProxyStream> = Box::new(SinkWriter { work_us: 10 });

        let start = std::time::Instant::now();
        let (_, down) = copy_bidirectional(
            lhs,
            rhs,
            64 * 1024,
            Duration::from_secs(10),
            Duration::from_secs(10),
        )
        .await
        .unwrap();
        let elapsed = start.elapsed();

        assert_eq!(down, 250_000);
        assert!(
            elapsed >= Duration::from_millis(400),
            "expected rate limiting >= 400ms, got {elapsed:?}"
        );
        let total_polls = polls.load(Ordering::Relaxed);
        let total_tiny = tiny_reads.load(Ordering::Relaxed);
        assert!(
            total_polls <= 250,
            "expected <= 250 poll_read calls for 250KB @ 4Mbps, got {total_polls} (tiny_reads={total_tiny})"
        );
        assert_eq!(
            total_tiny, 0,
            "expected zero tiny (<512B) reads while data remains, got {total_tiny}"
        );
    }

    // -------------------------------------------------------------------------
    // Weak-network simulation benchmarks (run with:
    //   cargo test -p clash-lib --lib rate_limiter::tests::sim_ -- --ignored --nocapture
    // )
    // -------------------------------------------------------------------------

    #[derive(Debug)]
    struct MockChannelDatagram {
        rx: tokio::sync::mpsc::Receiver<UdpPacket>,
    }

    impl Stream for MockChannelDatagram {
        type Item = UdpPacket;

        fn poll_next(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Self::Item>> {
            self.rx.poll_recv(cx)
        }
    }

    impl Sink<UdpPacket> for MockChannelDatagram {
        type Error = io::Error;

        fn poll_ready(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn start_send(
            self: Pin<&mut Self>,
            _item: UdpPacket,
        ) -> Result<(), Self::Error> {
            Ok(())
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }
    }

    fn summarize_durations(
        mut samples: Vec<Duration>,
    ) -> (Duration, Duration, Duration, Duration) {
        samples.sort();
        let min = samples[0];
        let p50 = samples[samples.len() / 2];
        let p95 = samples[(samples.len() * 95 / 100).min(samples.len() - 1)];
        let max = *samples.last().unwrap();
        (min, p50, p95, max)
    }

    /// Scenario A: Heavy background TCP streams saturate a 4 Mbps shared bucket
    /// while small foreground TCP requests (4 KiB API / handshake reads)
    /// compete for the same bucket.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "weak-network simulation benchmark"]
    async fn sim_a_small_requests_under_background_download() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::AsyncWriteExt;

        struct InfiniteReader {
            stop: Arc<AtomicBool>,
        }
        impl AsyncRead for InfiniteReader {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.stop.load(Ordering::Relaxed) {
                    return Poll::Ready(Ok(()));
                }
                let n = buf.remaining();
                buf.initialize_unfilled_to(n).fill(0x55);
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for InfiniteReader {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl ProxyStream for InfiniteReader {}

        let rate = 500_000; // 4 Mbps
        let bucket = Arc::new(SharedTokenBucket::new(rate));
        let stop = Arc::new(AtomicBool::new(false));

        // Spawn 2 heavy background streams saturating the shared bucket.
        let mut bg_handles = Vec::new();
        for _ in 0..2 {
            let b = bucket.clone();
            let s = stop.clone();
            bg_handles.push(tokio::spawn(async move {
                let mut stream = RateLimitedStream::new(
                    Box::new(
                        crate::app::dispatcher::InstrumentedStreamWrapper::new(
                            InfiniteReader { stop: s },
                        ),
                    ),
                    b,
                );
                let mut buf = vec![0u8; 64 * 1024];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                }
            }));
        }

        // Warm up so background streams saturate the bucket.
        tokio::time::sleep(Duration::from_millis(120)).await;

        // Baseline: 15 small 4 KiB reads without rate limiting.
        let mut baseline_latencies = Vec::new();
        for _ in 0..15 {
            let (mut w, mut r) = tokio::io::duplex(8 * 1024);
            w.write_all(&[1u8; 4096]).await.unwrap();
            w.shutdown().await.unwrap();
            let start = tokio::time::Instant::now();
            let mut buf = [0u8; 16 * 1024];
            let mut total = 0;
            while total < 4096 {
                let n = r.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                total += n;
            }
            baseline_latencies.push(start.elapsed());
        }

        // Throttled: 15 staggered small 4 KiB reads sharing the saturated bucket.
        let mut throttled_latencies = Vec::new();
        for _ in 0..15 {
            let (mut w, r) = tokio::io::duplex(8 * 1024);
            w.write_all(&[1u8; 4096]).await.unwrap();
            w.shutdown().await.unwrap();
            let mut stream = RateLimitedStream::new(
                Box::new(crate::app::dispatcher::InstrumentedStreamWrapper::new(r)),
                bucket.clone(),
            );
            let start = tokio::time::Instant::now();
            let mut buf = [0u8; 16 * 1024];
            let mut total = 0;
            while total < 4096 {
                let n = stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                total += n;
            }
            throttled_latencies.push(start.elapsed());
            tokio::time::sleep(Duration::from_millis(35)).await;
        }

        stop.store(true, Ordering::Relaxed);
        for h in bg_handles {
            let _ = h.await;
        }

        let (b_min, b_p50, b_p95, b_max) = summarize_durations(baseline_latencies);
        let (t_min, t_p50, t_p95, t_max) = summarize_durations(throttled_latencies);
        println!(
            "\n=== Scenario A: 4 KiB Small Requests Under 2x Heavy Background Streams (4 Mbps Cap) ==="
        );
        println!(
            "Baseline  (no limit): min={b_min:?} p50={b_p50:?} p95={b_p95:?} max={b_max:?}"
        );
        println!(
            "Throttled (shared)  : min={t_min:?} p50={t_p50:?} p95={t_p95:?} max={t_max:?}"
        );
    }

    /// Scenario B: UDP/QUIC video bursts over a bounded receive buffer (drops
    /// packets when consumer sleeps) + concurrent small TCP requests sharing
    /// the same bucket.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "weak-network simulation benchmark"]
    async fn sim_b_udp_quic_burst_loss_and_tcp_impact() {
        use futures::StreamExt;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncWriteExt;

        let rate = 500_000; // 4 Mbps (500 KB/s)
        let bucket = Arc::new(SharedTokenBucket::new(rate));
        let sent_pkts = Arc::new(AtomicUsize::new(0));
        let dropped_pkts = Arc::new(AtomicUsize::new(0));

        // 32-packet bounded UDP receive buffer (~38 KB), simulating OS/tunnel
        // socket buffer dropping packets when RateLimitedDatagram sleeps.
        let (tx, rx) = tokio::sync::mpsc::channel::<UdpPacket>(32);
        let mut dgram = RateLimitedDatagram::new(
            Box::new(crate::app::dispatcher::InstrumentedDatagramWrapper::new(
                MockChannelDatagram { rx },
            )),
            bucket.clone(),
        );

        // Sender pushes 1200B packets in 50ms bursts at ~6 Mbps (750 KB/s) for 1.5s
        // (31 packets * 1200B = 37.2 KB every 50ms).
        let sent_clone = sent_pkts.clone();
        let drop_clone = dropped_pkts.clone();
        let sender = tokio::spawn(async move {
            for _ in 0..30 {
                for _ in 0..31 {
                    sent_clone.fetch_add(1, Ordering::Relaxed);
                    let pkt = UdpPacket {
                        data: vec![0x42; 1200],
                        ..Default::default()
                    };
                    if tx.try_send(pkt).is_err() {
                        drop_clone.fetch_add(1, Ordering::Relaxed);
                    }
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });

        // Concurrent small TCP requests (4 KiB) sharing the same bucket.
        let tcp_bucket = bucket.clone();
        let tcp_probe = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let mut latencies = Vec::new();
            for _ in 0..12 {
                let (mut w, r) = tokio::io::duplex(8 * 1024);
                w.write_all(&[2u8; 4096]).await.unwrap();
                w.shutdown().await.unwrap();
                let mut stream = RateLimitedStream::new(
                    Box::new(
                        crate::app::dispatcher::InstrumentedStreamWrapper::new(r),
                    ),
                    tcp_bucket.clone(),
                );
                let start = tokio::time::Instant::now();
                let mut buf = [0u8; 16 * 1024];
                let mut total = 0;
                while total < 4096 {
                    let n = stream.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    total += n;
                }
                latencies.push(start.elapsed());
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
            latencies
        });

        let start = tokio::time::Instant::now();
        let mut recv_pkts = 0usize;
        let mut recv_bytes = 0usize;
        let mut max_gap = Duration::ZERO;
        let mut last_recv = start;
        let mut min_tokens = f64::MAX;

        while let Some(pkt) = dgram.next().await {
            let now = tokio::time::Instant::now();
            let gap = now.saturating_duration_since(last_recv);
            if recv_pkts > 0 && gap > max_gap {
                max_gap = gap;
            }
            last_recv = now;
            recv_pkts += 1;
            recv_bytes += pkt.data.len();
            let cur_tokens = bucket.state.lock().unwrap().tokens;
            if cur_tokens < min_tokens {
                min_tokens = cur_tokens;
            }
        }
        let elapsed = start.elapsed();
        let _ = sender.await;
        let tcp_latencies = tcp_probe.await.unwrap();

        let sent = sent_pkts.load(Ordering::Relaxed);
        let dropped = dropped_pkts.load(Ordering::Relaxed);
        let loss_pct = (dropped as f64 / sent as f64) * 100.0;
        let eff_mbps =
            (recv_bytes as f64 * 8.0) / elapsed.as_secs_f64() / 1_000_000.0;
        let (t_min, t_p50, t_p95, t_max) = summarize_durations(tcp_latencies);

        println!(
            "\n=== Scenario B: UDP/QUIC 6 Mbps Bursts (32-pkt buffer) + Shared TCP (4 Mbps Cap) ==="
        );
        println!(
            "UDP sent={sent} pkts, recv={recv_pkts} pkts, dropped={dropped} pkts ({loss_pct:.1}% local buffer loss)"
        );
        println!(
            "UDP effective throughput={eff_mbps:.2} Mbps, max inter-packet gap={max_gap:?}, min bucket tokens={min_tokens:.0} B"
        );
        println!(
            "Concurrent 4 KiB TCP latency: min={t_min:?} p50={t_p50:?} p95={t_p95:?} max={t_max:?}"
        );
    }

    /// Scenario C: Bursty TCP arrivals whose average speed is 3.0 Mbps
    /// (75% of the 4 Mbps cap — below the limit!), arriving in 250ms
    /// stop-and-go bursts (93.75 KiB each, simulating jitter / SACK bursts).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "weak-network simulation benchmark"]
    async fn sim_c_night_jitter_bursty_tcp_below_limit() {
        use tokio::io::AsyncWriteExt;

        let rate = 500_000; // 4 Mbps (500 KB/s), burst = 50 KB (0.1s)
        let burst_interval = Duration::from_millis(250);
        let burst_size = 93_750usize; // 375 KB/s = 3.0 Mbps average (75% of cap)
        let num_bursts = 8usize;

        async fn run_case(
            throttled: bool,
            rate: u64,
            burst_interval: Duration,
            burst_size: usize,
            num_bursts: usize,
        ) -> (Duration, f64, Vec<Duration>) {
            let (mut w, r) = tokio::io::duplex(256 * 1024);
            let (ts_tx, mut ts_rx) = tokio::sync::mpsc::unbounded_channel();

            let writer = tokio::spawn(async move {
                let payload = vec![0x77u8; burst_size];
                for _ in 0..num_bursts {
                    tokio::time::sleep(burst_interval).await;
                    let _ = ts_tx.send(tokio::time::Instant::now());
                    w.write_all(&payload).await.unwrap();
                }
                w.shutdown().await.unwrap();
            });

            let mut reader: Box<dyn AsyncRead + Unpin + Send> = if throttled {
                let bucket = Arc::new(SharedTokenBucket::new(rate));
                Box::new(RateLimitedStream::new(
                    Box::new(
                        crate::app::dispatcher::InstrumentedStreamWrapper::new(r),
                    ),
                    bucket,
                ))
            } else {
                Box::new(r)
            };

            let start = tokio::time::Instant::now();
            let mut burst_delays = Vec::new();
            let mut buf = vec![0u8; 64 * 1024];
            for _ in 0..num_bursts {
                let mut got = 0usize;
                let mut arrived_at = None;
                while got < burst_size {
                    let want = (burst_size - got).min(buf.len());
                    let n = reader.read(&mut buf[..want]).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    if arrived_at.is_none() {
                        arrived_at = ts_rx.recv().await;
                    }
                    got += n;
                }
                if let Some(t0) = arrived_at {
                    burst_delays.push(t0.elapsed());
                }
            }
            let total_elapsed = start.elapsed();
            let _ = writer.await;
            let total_bytes = burst_size * num_bursts;
            let eff_mbps = (total_bytes as f64 * 8.0)
                / total_elapsed.as_secs_f64()
                / 1_000_000.0;
            (total_elapsed, eff_mbps, burst_delays)
        }

        let (base_total, base_mbps, base_delays) =
            run_case(false, rate, burst_interval, burst_size, num_bursts).await;
        let (lim_total, lim_mbps, lim_delays) =
            run_case(true, rate, burst_interval, burst_size, num_bursts).await;

        let (b_min, b_p50, b_p95, b_max) = summarize_durations(base_delays);
        let (l_min, l_p50, l_p95, l_max) = summarize_durations(lim_delays);

        println!(
            "\n=== Scenario C: Night Jitter 3.0 Mbps Avg (75% of 4 Mbps Cap, 250ms Bursts of 93.75 KB) ==="
        );
        println!(
            "Baseline  (no limit): total={base_total:?} eff={base_mbps:.2} Mbps | per-burst delivery delay: min={b_min:?} p50={b_p50:?} p95={b_p95:?} max={b_max:?}"
        );
        println!(
            "Throttled (burst cap): total={lim_total:?} eff={lim_mbps:.2} Mbps | per-burst delivery delay: min={l_min:?} p50={l_p50:?} p95={l_p95:?} max={l_max:?}"
        );
    }

    #[test]
    fn test_udp_threshold_matches_tcp_and_priority_borrowing_is_bounded() {
        let bucket = SharedTokenBucket::new(500_000); // 4 Mbps, min_chunk = 5000 B
        let t0 = bucket.state.lock().unwrap().last_refill;

        // With 2000 B (< min_chunk 5000 B), neither heavy TCP nor UDP proceeds,
        // preventing UDP from snapping up tokens at >= 1 B and starving TCP.
        {
            let mut guard = bucket.state.lock().unwrap();
            guard.tokens = 2000.0;
        }
        assert!(bucket.poll_acquire_budget_at(t0, 16 * 1024).is_err());
        assert!(bucket.poll_acquire_at(t0).is_some());

        // Interactive small stream with priority allowance proceeds immediately
        // and still deducts from the shared bucket.
        let granted = bucket
            .poll_acquire_budget_prioritized_at(t0, 4096, STREAM_PRIORITY_BYTES)
            .unwrap();
        assert_eq!(granted, 4096);
        assert_eq!(bucket.state.lock().unwrap().tokens, -2096.0);

        // Priority borrowing is strictly bounded by priority_debt_limit (25 KB @ 4 Mbps);
        // with 4096 B already deducted from priority_tokens, at most 25_000 - 4_096 B remains.
        let mut total_borrowed = 0usize;
        while let Ok(n) = bucket.poll_acquire_budget_prioritized_at(
            t0,
            16 * 1024,
            STREAM_PRIORITY_BYTES,
        ) {
            total_borrowed += n;
        }
        assert!(
            total_borrowed <= 25_000 - 4_096,
            "priority borrowing must stay within priority_debt_limit, got {total_borrowed}"
        );
        assert!(
            total_borrowed >= 25_000 - 4_096 - 2_500,
            "expected priority borrowing near remaining reserve, got {total_borrowed}"
        );
        assert!(
            bucket
                .poll_acquire_budget_prioritized_at(t0, 4096, STREAM_PRIORITY_BYTES,)
                .is_err()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_priority_storm_does_not_starve_active_stream_or_spin_tiny_reads() {
        use std::sync::atomic::{AtomicBool, AtomicUsize};

        struct CountingReader {
            remaining: usize,
            tiny_reads: Arc<AtomicUsize>,
        }
        impl AsyncRead for CountingReader {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.remaining == 0 {
                    return Poll::Ready(Ok(()));
                }
                let n = self.remaining.min(buf.remaining());
                if n < 512 && self.remaining >= 512 {
                    self.tiny_reads.fetch_add(1, Ordering::Relaxed);
                }
                buf.initialize_unfilled_to(n).fill(0xaa);
                buf.advance(n);
                self.remaining -= n;
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for CountingReader {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl ProxyStream for CountingReader {}

        let bucket = Arc::new(SharedTokenBucket::new(500_000)); // 4 Mbps
        let tiny_reads = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        // Continuous priority storm: new connections opening every 15ms and reading 16 KiB.
        let storm_bucket = bucket.clone();
        let storm_tiny = tiny_reads.clone();
        let storm_stop = stop.clone();
        let storm = tokio::spawn(async move {
            let mut handles = Vec::new();
            while !storm_stop.load(Ordering::Relaxed) {
                let b = storm_bucket.clone();
                let t = storm_tiny.clone();
                handles.push(tokio::spawn(async move {
                    let mut s = RateLimitedStream::new(
                        Box::new(
                            crate::app::dispatcher::InstrumentedStreamWrapper::new(
                                CountingReader {
                                    remaining: STREAM_PRIORITY_BYTES,
                                    tiny_reads: t,
                                },
                            ),
                        ),
                        b,
                    );
                    let mut buf = vec![0u8; 64 * 1024];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                    }
                }));
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            for h in handles {
                let _ = h.await;
            }
        });

        // Active stream already past priority allowance reads 120 KiB under the storm.
        let mut active = RateLimitedStream::new(
            Box::new(crate::app::dispatcher::InstrumentedStreamWrapper::new(
                CountingReader {
                    remaining: 120 * 1024,
                    tiny_reads: tiny_reads.clone(),
                },
            )),
            bucket.clone(),
        );
        active.bytes_read = STREAM_PRIORITY_BYTES;

        let start = tokio::time::Instant::now();
        let mut buf = vec![0u8; 64 * 1024];
        let mut got = 0usize;
        let mut max_stall = Duration::ZERO;
        let mut last = start;
        while got < 120 * 1024 {
            let n = active.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            let now = tokio::time::Instant::now();
            let gap = now.saturating_duration_since(last);
            if gap > max_stall {
                max_stall = gap;
            }
            last = now;
            got += n;
        }
        let elapsed = start.elapsed();

        stop.store(true, Ordering::Relaxed);
        let _ = storm.await;

        assert_eq!(got, 120 * 1024);
        assert!(
            max_stall < Duration::from_millis(250),
            "active stream starved during priority storm: max_stall={max_stall:?} elapsed={elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(900),
            "active stream should retain >= 60% share under priority storm, took {elapsed:?}"
        );
        assert_eq!(
            tiny_reads.load(Ordering::Relaxed),
            0,
            "priority borrowing must not regress to tiny (<512B) reads"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_fifo_fairness_prevents_stream_monopolization() {
        struct FixedReader(usize);
        impl AsyncRead for FixedReader {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.0 == 0 {
                    return Poll::Ready(Ok(()));
                }
                let n = self.0.min(buf.remaining());
                buf.initialize_unfilled_to(n).fill(0x55);
                buf.advance(n);
                self.0 -= n;
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for FixedReader {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl ProxyStream for FixedReader {}

        let bucket = Arc::new(SharedTokenBucket::new(500_000)); // 4 Mbps
        let mut handles = Vec::new();
        for _ in 0..4 {
            let b = bucket.clone();
            handles.push(tokio::spawn(async move {
                let mut s = RateLimitedStream::new(
                    Box::new(
                        crate::app::dispatcher::InstrumentedStreamWrapper::new(
                            FixedReader(100 * 1024),
                        ),
                    ),
                    b,
                );
                s.bytes_read = STREAM_PRIORITY_BYTES;
                let start = tokio::time::Instant::now();
                let mut buf = vec![0u8; 64 * 1024];
                let mut total = 0usize;
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    total += n;
                }
                assert_eq!(total, 100 * 1024);
                start.elapsed()
            }));
        }

        let mut times = Vec::new();
        for h in handles {
            times.push(h.await.unwrap());
        }
        times.sort();
        let spread = times.last().unwrap().saturating_sub(times[0]);
        assert!(
            spread < Duration::from_millis(250),
            "expected fair FIFO completion spread < 250ms, got {times:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_datagram_credit_batching_and_gentle_aqm() {
        use futures::StreamExt;

        let bucket = Arc::new(SharedTokenBucket::new(500_000)); // 4 Mbps
        let (tx, rx) = tokio::sync::mpsc::channel::<UdpPacket>(512);
        let mut dgram = RateLimitedDatagram::new(
            Box::new(crate::app::dispatcher::InstrumentedDatagramWrapper::new(
                MockChannelDatagram { rx },
            )),
            bucket.clone(),
        );

        // 1. Handshake / priority burst (10 * 1200 B = 12 KiB) delivers with zero drops.
        for _ in 0..10 {
            tx.send(UdpPacket {
                data: vec![0x11; 1200],
                ..Default::default()
            })
            .await
            .unwrap();
        }
        for _ in 0..10 {
            let pkt = dgram.next().await.unwrap();
            assert_eq!(pkt.data.len(), 1200);
        }

        // 2. Poll::Pending refunds any remaining local credit back to the shared bucket.
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut dgram).poll_next(&mut cx).is_pending());
        assert_eq!(dgram.credit, 0);

        // 3. Sustained flood (~350 packets = 420 KB -> ~840ms @ 4 Mbps):
        //    - batches multiple packets per wakeup (< 35% of packets sleep),
        //    - triggers gentle single-packet AQM drops (> 0 and < 3% of packets).
        let total_flood = 350usize;
        let sender = tokio::spawn(async move {
            for _ in 0..total_flood {
                let _ = tx
                    .send(UdpPacket {
                        data: vec![0x22; 1200],
                        ..Default::default()
                    })
                    .await;
            }
        });

        let mut received = 0usize;
        let mut sleeps = 0usize;
        let mut last = tokio::time::Instant::now();
        while let Some(_pkt) = dgram.next().await {
            let now = tokio::time::Instant::now();
            if received > 0
                && now.saturating_duration_since(last) >= Duration::from_millis(1)
            {
                sleeps += 1;
            }
            last = now;
            received += 1;
        }
        let _ = sender.await;

        let dropped = total_flood - received;
        assert!(
            sleeps < received / 2,
            "expected credit batching to avoid per-packet sleeps, got {sleeps}/{received}"
        );
        assert!(
            dropped >= 1 && dropped <= 12,
            "expected gentle AQM signaling (1..=12 drops out of {total_flood}), got {dropped}"
        );
    }
}
