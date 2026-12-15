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

/// Recommended per-flow exempt download threshold (256 KiB) for config
/// generators; keeps handshakes, APIs, and small assets unthrottled.
#[cfg(test)]
pub const DEFAULT_THRESHOLD_BYTES: u64 = 256 * 1024;

/// Rate limit configuration for a proxy node or proxy group.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub struct ProxyRateLimitConfig {
    /// Download speed limit in bytes per second (0 means unlimited).
    /// Accepts numbers (bytes/s) or strings like `"4Mbps"`, `"3.5 Mbps"`, `"500KB/s"`.
    #[serde(deserialize_with = "deserialize_bandwidth")]
    pub down_limit: u64,
    /// Shared bucket key. Outbounds with the same key share a single token bucket;
    /// when omitted, each outbound gets its own independent bucket.
    #[serde(default)]
    pub rate_limit_group: Option<String>,
    /// Per-flow download bytes exempt before rate limiting engages (0, the
    /// default, throttles from byte 0). Accepts numbers or strings like `"256KB"`, `"1MiB"`.
    #[serde(default, deserialize_with = "deserialize_byte_size")]
    pub threshold: u64,
    /// Reject UDP/443 (QUIC) datagrams on this outbound so clients fall back to TCP/HTTP2.
    #[serde(default)]
    pub reject_quic: bool,
}

fn parse_scaled_u64(
    input: &str,
    label: &str,
    scale_unit: impl Fn(&str) -> Option<f64>,
) -> Result<u64, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err(format!("empty {label} string"));
    }

    let num_end = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let (num_str, unit_raw) = s.split_at(num_end);
    let value: f64 = num_str
        .trim()
        .parse()
        .map_err(|_| format!("invalid {label} number in `{input}`"))?;
    if !value.is_finite() || value < 0.0 {
        return Err(format!("invalid {label} value in `{input}`"));
    }

    let unit = unit_raw.trim();
    let mult = scale_unit(unit)
        .ok_or_else(|| format!("unsupported {label} unit `{unit}` in `{input}`"))?;
    let rounded = (value * mult).round();
    if !rounded.is_finite() || rounded > u64::MAX as f64 {
        return Err(format!("{label} value overflow in `{input}`"));
    }

    Ok(rounded as u64)
}

fn deserialize_u64_with<'de, D>(
    deserializer: D,
    label: &str,
    parse_str: impl Fn(&str) -> Result<u64, String>,
) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum ScalarValue {
        Int(u64),
        Float(f64),
        Str(String),
    }

    match ScalarValue::deserialize(deserializer)? {
        ScalarValue::Int(v) => Ok(v),
        ScalarValue::Float(v) => {
            let rounded = v.round();
            if rounded.is_finite() && rounded >= 0.0 && rounded <= u64::MAX as f64 {
                Ok(rounded as u64)
            } else {
                Err(serde::de::Error::custom(format!("invalid {label} float")))
            }
        }
        ScalarValue::Str(s) => parse_str(&s).map_err(serde::de::Error::custom),
    }
}

/// Parses a bandwidth string (e.g. `"4Mbps"`, `"3.5 Mbps"`, `"500KB/s"`, `"100000"`)
/// into bytes per second.
pub fn parse_bandwidth(input: &str) -> Result<u64, String> {
    parse_scaled_u64(input, "bandwidth", |unit| match unit {
        // Case-sensitive byte/s forms (distinguished from bit/s `bps`/`Kbps`/`Mbps`/`Gbps`).
        "Bps" => Some(1.0),
        "KBps" => Some(1_000.0),
        "KiBps" => Some(1_024.0),
        "MBps" => Some(1_000_000.0),
        "MiBps" => Some(1_048_576.0),
        "GBps" => Some(1_000_000_000.0),
        "GiBps" => Some(1_073_741_824.0),
        _ => match unit.to_ascii_lowercase().as_str() {
            "" | "b/s" => Some(1.0),
            "bps" | "bit/s" | "bits/s" => Some(1.0 / 8.0),
            "kbps" | "kbit/s" => Some(1_000.0 / 8.0),
            "mbps" | "mbit/s" => Some(1_000_000.0 / 8.0),
            "gbps" | "gbit/s" => Some(1_000_000_000.0 / 8.0),
            "kb" | "kb/s" => Some(1_000.0),
            "kib" | "kib/s" | "k" => Some(1_024.0),
            "mb" | "mb/s" => Some(1_000_000.0),
            "mib" | "mib/s" | "m" => Some(1_048_576.0),
            "gb" | "gb/s" => Some(1_000_000_000.0),
            "gib" | "gib/s" | "g" => Some(1_073_741_824.0),
            _ => None,
        },
    })
}

fn deserialize_bandwidth<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_u64_with(deserializer, "bandwidth", parse_bandwidth)
}

/// Parses a byte size string (e.g. `"256KB"`, `"256KiB"`, `"1MB"`, `"262144"`)
/// into bytes.
pub fn parse_byte_size(input: &str) -> Result<u64, String> {
    parse_scaled_u64(input, "byte size", |unit| {
        match unit.to_ascii_lowercase().as_str() {
            "" | "b" => Some(1.0),
            "kb" => Some(1_000.0),
            "kib" | "k" => Some(1_024.0),
            "mb" => Some(1_000_000.0),
            "mib" | "m" => Some(1_048_576.0),
            "gb" => Some(1_000_000_000.0),
            "gib" | "g" => Some(1_073_741_824.0),
            _ => None,
        }
    })
}

fn deserialize_byte_size<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_u64_with(deserializer, "byte size", parse_byte_size)
}

const WAITER_GRACE: Duration = Duration::from_millis(30);
const MAX_WAIT_QUEUED_SECS: f64 = 0.04;
// CoDel-style AQM for UDP/QUIC over buffered tunnels (e.g. VLESS UoT):
// signal congestion gently (~0.8-1% drop rate, below BBRv2's 2% threshold)
// after sustained backlog so standing queues don't trigger QUIC PTO storms.
const UDP_AQM_INTERVAL: Duration = Duration::from_millis(250);
const UDP_AQM_MIN_INTERVAL: Duration = Duration::from_millis(180);
const UDP_AQM_MIN_DROP_BYTES: usize = 256;
const UDP_AQM_WARMUP_BYTES: u64 = 64 * 1024;

static NEXT_FLOW_ID: AtomicU64 = AtomicU64::new(1);

fn next_flow_id() -> u64 {
    NEXT_FLOW_ID.fetch_add(1, Ordering::Relaxed)
}

struct Waiter {
    flow_id: u64,
    due_at: tokio::time::Instant,
}

struct BucketState {
    rate_bytes_per_sec: f64,
    burst_bytes: f64,
    tokens: f64,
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
    /// busy-spin on tiny 1..20 byte reads.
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

    fn id(&self) -> usize {
        self as *const Self as usize
    }

    pub fn new(bytes_per_sec: u64) -> Self {
        let (rate, burst) = Self::compute_rate_and_burst(bytes_per_sec);
        Self {
            state: Mutex::new(BucketState {
                rate_bytes_per_sec: rate,
                burst_bytes: burst,
                tokens: 0.0,
                last_refill: tokio::time::Instant::now(),
                waiters: VecDeque::new(),
            }),
        }
    }

    /// Updates the rate if the config changed across a reload.
    pub fn update_rate(&self, bytes_per_sec: u64) {
        let (rate, burst) = Self::compute_rate_and_burst(bytes_per_sec);
        let mut guard = self.state.lock().unwrap();
        guard.refill(tokio::time::Instant::now());
        guard.rate_bytes_per_sec = rate;
        guard.burst_bytes = burst;
        if guard.tokens > burst {
            guard.tokens = burst;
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

    fn poll_acquire_flow(
        &self,
        flow_id: u64,
        max_bytes: usize,
    ) -> Result<usize, Duration> {
        self.poll_acquire_flow_at(flow_id, tokio::time::Instant::now(), max_bytes)
    }

    #[cfg(test)]
    fn poll_acquire_budget_at(
        &self,
        now: tokio::time::Instant,
        max_bytes: usize,
    ) -> Result<usize, Duration> {
        self.poll_acquire_flow_at(0, now, max_bytes)
    }

    fn poll_acquire_flow_at(
        &self,
        flow_id: u64,
        now: tokio::time::Instant,
        max_bytes: usize,
    ) -> Result<usize, Duration> {
        if max_bytes == 0 {
            return Ok(0);
        }
        let mut guard = self.state.lock().unwrap();
        guard.refill(now);
        guard.prune_stale_waiters(now);
        let min_chunk = guard.min_read_chunk(max_bytes);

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
            Ok(granted)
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
        if bytes == 0 {
            return;
        }
        let mut guard = self.state.lock().unwrap();
        guard.tokens = (guard.tokens + bytes as f64).min(guard.burst_bytes);
    }

    /// Deducts excess bytes from the bucket when a datagram exceeds local credit.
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
    configs: HashMap<String, ProxyRateLimitConfig>,
    buckets: Mutex<HashMap<String, Weak<SharedTokenBucket>>>,
}

impl RateLimiterRegistry {
    pub fn with_configs(configs: HashMap<String, ProxyRateLimitConfig>) -> Self {
        Self {
            configs,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn config_names(&self) -> impl Iterator<Item = &str> {
        self.configs.keys().map(String::as_str)
    }

    pub fn wrap(&self, handler: AnyOutboundHandler) -> AnyOutboundHandler {
        let cfg = self.configs.get(handler.name());
        wrap_rate_limited(handler, cfg, self)
    }

    pub fn wrap_in_place(
        &self,
        handlers: &mut HashMap<String, AnyOutboundHandler>,
        name: &str,
    ) {
        let Some(cfg) = self.configs.get(name) else {
            return;
        };
        if let Some(h) = handlers.remove(name) {
            handlers.insert(name.to_owned(), wrap_rate_limited(h, Some(cfg), self));
        }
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
        threshold: cfg.threshold,
        reject_quic: cfg.reject_quic,
    })
}

/// OutboundHandler decorator that enforces a shared download rate limit on
/// streams and datagrams returned by the inner handler.
#[derive(Debug)]
pub struct RateLimitedOutboundHandler {
    inner: AnyOutboundHandler,
    bucket: Arc<SharedTokenBucket>,
    threshold: u64,
    reject_quic: bool,
}

impl RateLimitedOutboundHandler {
    fn wrap_stream(&self, stream: BoxedInstrumentedStream) -> BoxedInstrumentedStream {
        // Avoid charging the same shared bucket twice when nested handlers reuse
        // a rate-limit-group.
        if stream.rate_limit_bucket_count(self.bucket.id()) > 0 {
            return stream;
        }
        Box::new(RateLimitedStream::with_threshold(
            stream,
            self.bucket.clone(),
            self.threshold,
        ))
    }

    fn wrap_datagram(
        &self,
        dgram: BoxedInstrumentedDatagram,
    ) -> BoxedInstrumentedDatagram {
        if dgram.rate_limit_bucket_count(self.bucket.id()) > 0 {
            return dgram;
        }
        Box::new(RateLimitedDatagram::with_threshold(
            dgram,
            self.bucket.clone(),
            self.threshold,
        ))
    }

    fn check_quic_policy(&self, sess: &Session) -> io::Result<()> {
        if self.reject_quic && sess.destination.port() == 443 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "QUIC rejected by rate limiter",
            ));
        }
        Ok(())
    }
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
        Ok(self.wrap_stream(stream))
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedInstrumentedDatagram> {
        self.check_quic_policy(sess)?;
        let dgram = self.inner.connect_datagram(sess, resolver).await?;
        Ok(self.wrap_datagram(dgram))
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
        Ok(self.wrap_stream(stream))
    }

    async fn connect_datagram_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedInstrumentedDatagram> {
        self.check_quic_policy(sess)?;
        let dgram = self
            .inner
            .connect_datagram_with_connector(sess, resolver, connector)
            .await?;
        Ok(self.wrap_datagram(dgram))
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
/// once per-flow bytes exceed `threshold`, while forwarding `AsyncWrite`,
/// `ProxyStream`, and `InstrumentedStream`.
struct RateLimitedStream {
    inner: BoxedInstrumentedStream,
    bucket: Arc<SharedTokenBucket>,
    flow_id: u64,
    sleep: ReusableSleep,
    threshold: u64,
    bytes_read: u64,
}

impl RateLimitedStream {
    #[cfg(test)]
    fn new(inner: BoxedInstrumentedStream, bucket: Arc<SharedTokenBucket>) -> Self {
        Self::with_threshold(inner, bucket, 0)
    }

    fn with_threshold(
        inner: BoxedInstrumentedStream,
        bucket: Arc<SharedTokenBucket>,
        threshold: u64,
    ) -> Self {
        Self {
            inner,
            bucket,
            flow_id: next_flow_id(),
            sleep: ReusableSleep::default(),
            threshold,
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

        // Exempt small/initial flow bytes completely so interactive requests
        // never contend on or deduct from the shared bucket.
        if self.bytes_read < self.threshold {
            let exempt_cap =
                (self.threshold - self.bytes_read).min(max_read as u64) as usize;
            let (res, read_bytes) = {
                let mut limited =
                    ReadBuf::new(buf.initialize_unfilled_to(exempt_cap));
                let res = Pin::new(&mut self.inner).poll_read(cx, &mut limited);
                let n = limited.filled().len();
                (res, n)
            };
            if read_bytes > 0 {
                buf.advance(read_bytes);
                self.bytes_read = self.bytes_read.saturating_add(read_bytes as u64);
            }
            return res;
        }

        loop {
            if self.sleep.poll_pending(cx) {
                return Poll::Pending;
            }

            let granted = match self.bucket.poll_acquire_flow(self.flow_id, max_read)
            {
                Ok(n) => n,
                Err(wait) => {
                    if self.sleep.arm_and_poll(wait, cx) {
                        return Poll::Pending;
                    }
                    continue;
                }
            };

            let (res, read_bytes) = {
                let mut limited = ReadBuf::new(buf.initialize_unfilled_to(granted));
                let res = Pin::new(&mut self.inner).poll_read(cx, &mut limited);
                let n = limited.filled().len();
                (res, n)
            };
            if read_bytes > 0 {
                buf.advance(read_bytes);
                self.bytes_read = self.bytes_read.saturating_add(read_bytes as u64);
            }
            let unused = granted.saturating_sub(read_bytes);
            if unused > 0 {
                self.bucket.refund(unused);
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

    fn rate_limit_bucket_count(&self, bucket_id: usize) -> usize {
        usize::from(self.bucket.id() == bucket_id)
            + self.inner.rate_limit_bucket_count(bucket_id)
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
/// using a `SharedTokenBucket` with local credit batching and CoDel-style AQM
/// once per-flow bytes exceed `threshold`.
struct RateLimitedDatagram {
    inner: BoxedInstrumentedDatagram,
    bucket: Arc<SharedTokenBucket>,
    flow_id: u64,
    sleep: ReusableSleep,
    threshold: u64,
    bytes_read: u64,
    credit: usize,
    throttled: bool,
    backlog_since: Option<tokio::time::Instant>,
    next_drop_at: Option<tokio::time::Instant>,
    drop_count: u32,
}

impl RateLimitedDatagram {
    fn with_threshold(
        inner: BoxedInstrumentedDatagram,
        bucket: Arc<SharedTokenBucket>,
        threshold: u64,
    ) -> Self {
        Self {
            inner,
            bucket,
            flow_id: next_flow_id(),
            sleep: ReusableSleep::default(),
            threshold,
            bytes_read: 0,
            credit: 0,
            throttled: false,
            backlog_since: None,
            next_drop_at: None,
            drop_count: 0,
        }
    }

    fn refund_credit(&mut self) {
        if self.credit > 0 {
            self.bucket.refund(self.credit);
            self.credit = 0;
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
            || self.bytes_read.saturating_sub(self.threshold) <= UDP_AQM_WARMUP_BYTES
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
        if self.bytes_read < self.threshold {
            return match Pin::new(&mut self.inner).poll_next(cx) {
                Poll::Ready(Some(pkt)) => {
                    self.bytes_read =
                        self.bytes_read.saturating_add(pkt.data.len() as u64);
                    Poll::Ready(Some(pkt))
                }
                other => other,
            };
        }

        loop {
            if self.sleep.poll_pending(cx) {
                return Poll::Pending;
            }

            if self.credit == 0 {
                let quantum = self.bucket.datagram_quantum();
                match self.bucket.poll_acquire_flow(self.flow_id, quantum) {
                    Ok(granted) => {
                        self.credit = granted;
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
                        self.bytes_read =
                            self.bytes_read.saturating_add(len as u64);
                        if len <= self.credit {
                            self.credit -= len;
                        } else {
                            let excess = len - self.credit;
                            self.credit = 0;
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

    fn rate_limit_bucket_count(&self, bucket_id: usize) -> usize {
        usize::from(self.bucket.id() == bucket_id)
            + self.inner.rate_limit_bucket_count(bucket_id)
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
    fn test_parse_byte_size_units() {
        assert_eq!(parse_byte_size("0").unwrap(), 0);
        assert_eq!(parse_byte_size("262144").unwrap(), 262_144);
        assert_eq!(parse_byte_size("512B").unwrap(), 512);
        assert_eq!(parse_byte_size("256KB").unwrap(), 256_000);
        assert_eq!(parse_byte_size("256KiB").unwrap(), 262_144);
        assert_eq!(parse_byte_size("256K").unwrap(), 262_144);
        assert_eq!(parse_byte_size("1MB").unwrap(), 1_000_000);
        assert_eq!(parse_byte_size("1MiB").unwrap(), 1_048_576);
        assert_eq!(parse_byte_size("0.5 MiB").unwrap(), 524_288);
        assert!(parse_byte_size("invalid").is_err());
        assert!(parse_byte_size("10Mbps").is_err());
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
        assert_eq!(cfg.threshold, 0);
        assert!(!cfg.reject_quic);

        let full_yaml = r#"
            down-limit: "3.5Mbps"
            threshold: "512KB"
            reject-quic: true
        "#;
        let full: ProxyRateLimitConfig = serde_yaml::from_str(full_yaml).unwrap();
        assert_eq!(full.down_limit, 437_500);
        assert_eq!(full.rate_limit_group, None);
        assert_eq!(full.threshold, 512_000);
        assert!(full.reject_quic);

        let zero_threshold_yaml = r#"
            down-limit: "2Mbps"
            threshold: 0
        "#;
        let zero: ProxyRateLimitConfig =
            serde_yaml::from_str(zero_threshold_yaml).unwrap();
        assert_eq!(zero.threshold, 0);
    }

    #[test]
    fn test_token_bucket_starts_empty_and_reserves_budget() {
        let bucket = SharedTokenBucket::new(100_000);
        let t0 = bucket.state.lock().unwrap().last_refill;

        // Starts empty: acquire does not succeed at t0.
        assert!(bucket.poll_acquire_budget_at(t0, 4096).is_err());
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

        // Sub-1.0 token is never enough to proceed.
        {
            let mut guard = bucket.state.lock().unwrap();
            guard.tokens = 0.5;
        }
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

    #[tokio::test]
    async fn test_stream_threshold_exempts_small_flows_and_throttles_afterward() {
        use tokio::io::AsyncWriteExt;

        // Very slow bucket (10 KB/s) starting completely empty.
        let bucket = Arc::new(SharedTokenBucket::new(10_000));
        let (mut writer, reader) = tokio::io::duplex(64 * 1024);
        let threshold = 16 * 1024u64;
        let mut stream = RateLimitedStream::with_threshold(
            Box::new(crate::app::dispatcher::InstrumentedStreamWrapper::new(
                reader,
            )),
            bucket.clone(),
            threshold,
        );

        // Write 24 KiB: first 16 KiB must pass immediately without touching the bucket,
        // remaining 8 KiB must be throttled at 10 KB/s (~800ms).
        writer.write_all(&vec![b'z'; 24 * 1024]).await.unwrap();
        writer.shutdown().await.unwrap();

        let tokens_before = bucket.state.lock().unwrap().tokens;
        let mut exempt_buf = vec![0u8; 32 * 1024];
        let start_exempt = tokio::time::Instant::now();
        let n1 = stream.read(&mut exempt_buf).await.unwrap();
        let exempt_elapsed = start_exempt.elapsed();
        assert_eq!(n1, 16 * 1024);
        assert!(
            exempt_elapsed < Duration::from_millis(50),
            "exempt reads should not block on empty bucket, took {exempt_elapsed:?}"
        );
        assert!(
            bucket.state.lock().unwrap().tokens >= tokens_before,
            "exempt reads must not deduct tokens from the shared bucket"
        );

        let start_throttled = tokio::time::Instant::now();
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
        let throttled_elapsed = start_throttled.elapsed();
        assert_eq!(rest.len(), 8 * 1024);
        assert!(
            throttled_elapsed >= Duration::from_millis(600),
            "bytes past threshold must be throttled, took {throttled_elapsed:?}"
        );
    }

    #[tokio::test]
    async fn test_reject_quic_blocks_udp_443_only() {
        use crate::{
            app::dns::MockClashResolver,
            proxy::mocks::MockDummyOutboundHandler,
            session::SocksAddr,
        };

        let mut mock = MockDummyOutboundHandler::new();
        mock.expect_name().return_const("select.Youtube".to_owned());
        mock.expect_connect_stream().returning(|_, _| {
            let (_, reader) = tokio::io::duplex(1024);
            Ok(Box::new(
                crate::app::dispatcher::InstrumentedStreamWrapper::new(reader),
            ))
        });
        mock.expect_connect_datagram().returning(|_, _| {
            let (_tx, rx) = tokio::sync::mpsc::channel(4);
            Ok(Box::new(
                crate::app::dispatcher::InstrumentedDatagramWrapper::new(
                    MockChannelDatagram { rx },
                ),
            ))
        });

        let registry = RateLimiterRegistry::default();
        let cfg = ProxyRateLimitConfig {
            down_limit: 500_000,
            rate_limit_group: None,
            threshold: DEFAULT_THRESHOLD_BYTES,
            reject_quic: true,
        };
        let handler = wrap_rate_limited(Arc::new(mock), Some(&cfg), &registry);
        let resolver: ThreadSafeDNSResolver = Arc::new(MockClashResolver::new());

        let quic_sess = Session {
            destination: SocksAddr::Domain("rr1---sn.googlevideo.com".into(), 443),
            ..Default::default()
        };
        let err = handler
            .connect_datagram(&quic_sess, resolver.clone())
            .await
            .err()
            .expect("UDP/443 must be rejected when reject_quic is true");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // TCP/443 and non-443 UDP (e.g. DNS 53) remain allowed.
        assert!(
            handler
                .connect_stream(&quic_sess, resolver.clone())
                .await
                .is_ok()
        );
        let dns_sess = Session {
            destination: SocksAddr::Domain("dns.google".into(), 53),
            ..Default::default()
        };
        assert!(handler.connect_datagram(&dns_sess, resolver).await.is_ok());
    }

    #[tokio::test]
    async fn test_nested_wrappers_with_same_bucket_do_not_stack() {
        use crate::{
            app::dns::MockClashResolver,
            proxy::mocks::MockDummyOutboundHandler,
        };

        let mut mock = MockDummyOutboundHandler::new();
        mock.expect_name().return_const("node-a".to_owned());
        mock.expect_connect_stream().returning(|_, _| {
            let (_, reader) = tokio::io::duplex(1024);
            Ok(Box::new(
                crate::app::dispatcher::InstrumentedStreamWrapper::new(reader),
            ))
        });
        mock.expect_connect_datagram().returning(|_, _| {
            let (_tx, rx) = tokio::sync::mpsc::channel(4);
            Ok(Box::new(
                crate::app::dispatcher::InstrumentedDatagramWrapper::new(
                    MockChannelDatagram { rx },
                ),
            ))
        });

        let registry = RateLimiterRegistry::default();
        let cfg = ProxyRateLimitConfig {
            down_limit: 500_000,
            rate_limit_group: Some("shared".to_owned()),
            threshold: 0,
            reject_quic: false,
        };
        let inner = wrap_rate_limited(Arc::new(mock), Some(&cfg), &registry);
        let outer = wrap_rate_limited(inner, Some(&cfg), &registry);
        let bucket_id = registry.get_or_create("shared", 500_000).id();
        let resolver: ThreadSafeDNSResolver = Arc::new(MockClashResolver::new());
        let sess = Session::default();

        let stream = outer
            .connect_stream(&sess, resolver.clone())
            .await
            .expect("connect stream");
        assert_eq!(
            stream.rate_limit_bucket_count(bucket_id),
            1,
            "nested wrappers sharing one bucket must keep a single limiter layer"
        );

        let dgram = outer
            .connect_datagram(&sess, resolver)
            .await
            .expect("connect datagram");
        assert_eq!(
            dgram.rate_limit_bucket_count(bucket_id),
            1,
            "nested datagram wrappers sharing one bucket must keep a single limiter layer"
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
        let mut dgram = RateLimitedDatagram::with_threshold(
            Box::new(crate::app::dispatcher::InstrumentedDatagramWrapper::new(
                MockChannelDatagram { rx },
            )),
            bucket.clone(),
            12 * 1024,
        );

        // 1. Exempt threshold burst (10 * 1200 B = 12_000 B < 12 KiB) delivers
        //    immediately with zero sleeps, zero drops, and zero token deduction.
        let tokens_before = bucket.state.lock().unwrap().tokens;
        for _ in 0..10 {
            tx.send(UdpPacket {
                data: vec![0x11; 1200],
                ..Default::default()
            })
            .await
            .unwrap();
        }
        let start_exempt = tokio::time::Instant::now();
        for _ in 0..10 {
            let pkt = dgram.next().await.unwrap();
            assert_eq!(pkt.data.len(), 1200);
        }
        assert!(
            start_exempt.elapsed() < Duration::from_millis(50),
            "exempt datagrams must not sleep on empty bucket"
        );
        assert!(bucket.state.lock().unwrap().tokens >= tokens_before);

        // Cross the 12 KiB threshold with one more packet.
        tx.send(UdpPacket {
            data: vec![0x11; 1200],
            ..Default::default()
        })
        .await
        .unwrap();
        let _ = dgram.next().await.unwrap();

        // 2. Poll::Pending refunds any remaining local credit back to the shared bucket.
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut dgram).poll_next(&mut cx).is_pending());
        assert_eq!(dgram.credit, 0);

        // 3. Sustained flood (~350 packets = 420 KB -> ~840ms @ 4 Mbps):
        //    - batches multiple packets per wakeup (< 50% of packets sleep),
        //    - triggers gentle single-packet AQM drops (> 0 and <= 12 packets).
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
