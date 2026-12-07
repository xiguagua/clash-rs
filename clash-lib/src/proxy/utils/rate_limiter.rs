use std::{
    collections::HashMap,
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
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

struct BucketState {
    rate_bytes_per_sec: f64,
    burst_bytes: f64,
    tokens: f64,
    last_refill: tokio::time::Instant,
}

impl BucketState {
    fn refill(&mut self, now: tokio::time::Instant) {
        let elapsed = now.saturating_duration_since(self.last_refill);
        if !elapsed.is_zero() {
            self.tokens = (self.tokens
                + elapsed.as_secs_f64() * self.rate_bytes_per_sec)
                .min(self.burst_bytes);
            self.last_refill = now;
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
        // Allow a 100ms burst cap (minimum 16 KiB) so a single read can cover a
        // TLS record without micro-fragmenting, while starting empty (0 tokens)
        // so newly created buckets do not grant an unthrottled initial burst.
        let burst = f64::max(16.0 * 1024.0, rate * 0.1);
        (rate, burst)
    }

    pub fn new(bytes_per_sec: u64) -> Self {
        let (rate, burst) = Self::compute_rate_and_burst(bytes_per_sec);
        Self {
            state: Mutex::new(BucketState {
                rate_bytes_per_sec: rate,
                burst_bytes: burst,
                tokens: 0.0,
                last_refill: tokio::time::Instant::now(),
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

    /// Reserves up to `max_bytes` from the bucket when at least one minimum
    /// pacing chunk is available, or returns `Err(wait)` with the duration to
    /// sleep before re-checking. Unused bytes from a shorter read must be
    /// returned via [`refund`](Self::refund).
    pub fn poll_acquire_budget(&self, max_bytes: usize) -> Result<usize, Duration> {
        self.poll_acquire_budget_at(tokio::time::Instant::now(), max_bytes)
    }

    fn poll_acquire_budget_at(
        &self,
        now: tokio::time::Instant,
        max_bytes: usize,
    ) -> Result<usize, Duration> {
        if max_bytes == 0 {
            return Ok(0);
        }
        let mut guard = self.state.lock().unwrap();
        guard.refill(now);
        let min_chunk = guard.min_read_chunk(max_bytes);
        if guard.tokens >= min_chunk {
            let available = guard.tokens.floor() as usize;
            let granted = available.min(max_bytes).max(1);
            guard.tokens -= granted as f64;
            Ok(granted)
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

    /// Returns `None` if the bucket has at least 1 token and a datagram read
    /// may proceed, or `Some(wait)` with the duration to sleep before
    /// re-checking.
    pub fn poll_acquire(&self) -> Option<Duration> {
        self.poll_acquire_at(tokio::time::Instant::now())
    }

    fn poll_acquire_at(&self, now: tokio::time::Instant) -> Option<Duration> {
        let mut guard = self.state.lock().unwrap();
        guard.refill(now);
        if guard.tokens >= 1.0 {
            None
        } else {
            let deficit = 1.0 - guard.tokens;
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
        let min_debt = -guard.rate_bytes_per_sec * 2.0;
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
        Ok(Box::new(RateLimitedStream {
            inner: stream,
            bucket: self.bucket.clone(),
            sleep: ReusableSleep::default(),
        }))
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedInstrumentedDatagram> {
        let dgram = self.inner.connect_datagram(sess, resolver).await?;
        Ok(Box::new(RateLimitedDatagram {
            inner: dgram,
            bucket: self.bucket.clone(),
            sleep: ReusableSleep::default(),
        }))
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
        Ok(Box::new(RateLimitedStream {
            inner: stream,
            bucket: self.bucket.clone(),
            sleep: ReusableSleep::default(),
        }))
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
        Ok(Box::new(RateLimitedDatagram {
            inner: dgram,
            bucket: self.bucket.clone(),
            sleep: ReusableSleep::default(),
        }))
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
    sleep: ReusableSleep,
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

            let granted = match self.bucket.poll_acquire_budget(max_read) {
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
/// using a `SharedTokenBucket`.
struct RateLimitedDatagram {
    inner: BoxedInstrumentedDatagram,
    bucket: Arc<SharedTokenBucket>,
    sleep: ReusableSleep,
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

            if let Some(wait) = self.bucket.poll_acquire() {
                if self.sleep.arm_and_poll(wait, cx) {
                    return Poll::Pending;
                }
                continue;
            }

            let res = Pin::new(&mut self.inner).poll_next(cx);
            if let Poll::Ready(Some(ref pkt)) = res
                && !pkt.data.is_empty()
            {
                self.bucket.consume(pkt.data.len());
            }
            return res;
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

        // Refund returns unused tokens and caps at burst_bytes (16 KiB for 100 KB/s).
        bucket.refund(1_500);
        assert_eq!(bucket.poll_acquire_budget_at(t1, 4_096).unwrap(), 1_500);
        bucket.refund(100_000);
        assert_eq!(
            bucket.poll_acquire_budget_at(t1, 100_000).unwrap(),
            16 * 1024
        );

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
        let big = SharedTokenBucket::new(1_000_000); // burst = 100_000
        let bt0 = big.state.lock().unwrap().last_refill;
        {
            let mut guard = big.state.lock().unwrap();
            guard.tokens = 100_000.0;
        }
        big.update_rate(100_000); // new burst = 16 KiB
        assert_eq!(big.poll_acquire_budget_at(bt0, 100_000).unwrap(), 16 * 1024);
    }

    #[tokio::test]
    async fn test_rate_limited_stream_caps_read_and_refunds() {
        use tokio::io::AsyncWriteExt;

        let bucket = Arc::new(SharedTokenBucket::new(200_000));
        let (mut writer, reader) = tokio::io::duplex(16 * 1024);
        let mut stream = RateLimitedStream {
            inner: Box::new(crate::app::dispatcher::InstrumentedStreamWrapper::new(
                reader,
            )),
            bucket: bucket.clone(),
            sleep: ReusableSleep::default(),
        };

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

        let mut s1 = RateLimitedStream {
            inner: Box::new(crate::app::dispatcher::InstrumentedStreamWrapper::new(
                r1,
            )),
            bucket: bucket.clone(),
            sleep: ReusableSleep::default(),
        };
        let mut s2 = RateLimitedStream {
            inner: Box::new(crate::app::dispatcher::InstrumentedStreamWrapper::new(
                r2,
            )),
            bucket,
            sleep: ReusableSleep::default(),
        };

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
        let rhs: BoxedInstrumentedStream = Box::new(RateLimitedStream {
            inner: Box::new(crate::app::dispatcher::InstrumentedStreamWrapper::new(
                reader,
            )),
            bucket,
            sleep: ReusableSleep::default(),
        });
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
}
