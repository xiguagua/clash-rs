use std::{
    collections::HashMap,
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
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

    let unit = unit_raw.trim().to_ascii_lowercase();
    let bytes_per_sec = match unit.as_str() {
        "" | "b/s" | "bps_bytes" => value,
        "bps" | "bit/s" | "bits/s" => value / 8.0,
        "kbps" | "kb/s_bits" | "kbit/s" => value * 1_000.0 / 8.0,
        "mbps" | "mbit/s" => value * 1_000_000.0 / 8.0,
        "gbps" | "gbit/s" => value * 1_000_000_000.0 / 8.0,
        "kb" | "kb/s" | "kbps_bytes" => value * 1_000.0,
        "kib" | "kib/s" | "k" => value * 1_024.0,
        "mb" | "mb/s" => value * 1_000_000.0,
        "mib" | "mib/s" | "m" => value * 1_048_576.0,
        "gb" | "gb/s" => value * 1_000_000_000.0,
        "gib" | "gib/s" | "g" => value * 1_073_741_824.0,
        _ => {
            // Handle case-sensitive distinction like "MBps" vs "Mbps" before lowercasing
            // if someone passes "KBps" / "MBps" / "GBps".
            return Err(format!(
                "unsupported bandwidth unit `{unit_raw}` in `{input}`"
            ));
        }
    };

    Ok(bytes_per_sec.round() as u64)
}

fn parse_bandwidth_case_aware(input: &str) -> Result<u64, String> {
    let s = input.trim();
    let num_end = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let (num_str, unit_raw) = s.split_at(num_end);
    let unit = unit_raw.trim();
    if matches!(unit, "KBps" | "MBps" | "GBps") {
        let value: f64 = num_str
            .trim()
            .parse()
            .map_err(|_| format!("invalid bandwidth number in `{input}`"))?;
        if !value.is_finite() || value < 0.0 {
            return Err(format!("invalid bandwidth value in `{input}`"));
        }
        let mult = match unit {
            "KBps" => 1_000.0,
            "MBps" => 1_000_000.0,
            "GBps" => 1_000_000_000.0,
            _ => unreachable!(),
        };
        return Ok((value * mult).round() as u64);
    }
    parse_bandwidth(input)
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
            if v.is_finite() && v >= 0.0 {
                Ok(v.round() as u64)
            } else {
                Err(serde::de::Error::custom("invalid bandwidth float"))
            }
        }
        BandwidthValue::Str(s) => {
            parse_bandwidth_case_aware(&s).map_err(serde::de::Error::custom)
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
            {
                f.round() as u64
            } else {
                return None;
            }
        }
        serde_yaml::Value::String(s) => parse_bandwidth_case_aware(s).ok()?,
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
    pub fn new(bytes_per_sec: u64) -> Self {
        let rate = (bytes_per_sec.max(1)) as f64;
        // Allow a 250ms burst (minimum 64 KiB) so TLS handshakes and initial
        // segments do not stall, while steady-state throughput tracks `rate`.
        let burst = f64::max(64.0 * 1024.0, rate * 0.25);
        Self {
            state: Mutex::new(BucketState {
                rate_bytes_per_sec: rate,
                burst_bytes: burst,
                tokens: burst,
                last_refill: tokio::time::Instant::now(),
            }),
        }
    }

    /// Updates the rate if the config changed across a reload.
    pub fn update_rate(&self, bytes_per_sec: u64) {
        let rate = (bytes_per_sec.max(1)) as f64;
        let burst = f64::max(64.0 * 1024.0, rate * 0.25);
        let mut guard = self.state.lock().unwrap();
        guard.refill(tokio::time::Instant::now());
        guard.rate_bytes_per_sec = rate;
        guard.burst_bytes = burst;
        if guard.tokens > burst {
            guard.tokens = burst;
        }
    }

    /// Returns `None` if the bucket has positive tokens and a read may proceed,
    /// or `Some(wait)` with the duration to sleep before re-checking.
    pub fn poll_acquire(&self) -> Option<Duration> {
        let now = tokio::time::Instant::now();
        let mut guard = self.state.lock().unwrap();
        guard.refill(now);
        if guard.tokens > 0.0 {
            None
        } else {
            let deficit = -guard.tokens + 1.0;
            let secs = (deficit / guard.rate_bytes_per_sec).clamp(0.001, 0.5);
            Some(Duration::from_secs_f64(secs))
        }
    }

    /// Deducts the actual number of bytes read from the bucket.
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
    buckets: Mutex<HashMap<String, Arc<SharedTokenBucket>>>,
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
        if let Some(existing) = guard.get(group) {
            existing.update_rate(bytes_per_sec);
            existing.clone()
        } else {
            let bucket = Arc::new(SharedTokenBucket::new(bytes_per_sec));
            guard.insert(group.to_owned(), bucket.clone());
            bucket
        }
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
            sleep: None,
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
            sleep: None,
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
            sleep: None,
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
            sleep: None,
        }))
    }

    fn try_as_group_handler(&self) -> Option<&dyn GroupProxyAPIResponse> {
        self.inner.try_as_group_handler()
    }

    fn try_as_plain_handler(&self) -> Option<&dyn PlainProxyAPIResponse> {
        self.inner.try_as_plain_handler()
    }
}

/// Stream wrapper that throttles `AsyncRead::poll_read` using a `SharedTokenBucket`
/// while forwarding `AsyncWrite`, `ProxyStream`, and `InstrumentedStream`.
struct RateLimitedStream {
    inner: BoxedInstrumentedStream,
    bucket: Arc<SharedTokenBucket>,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl AsyncRead for RateLimitedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if let Some(sleep) = self.sleep.as_mut() {
                if sleep.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                self.sleep = None;
            }

            if let Some(wait) = self.bucket.poll_acquire() {
                let mut sleep = Box::pin(tokio::time::sleep(wait));
                if sleep.as_mut().poll(cx).is_pending() {
                    self.sleep = Some(sleep);
                    return Poll::Pending;
                }
                continue;
            }

            let before = buf.filled().len();
            let res = Pin::new(&mut self.inner).poll_read(cx, buf);
            if let Poll::Ready(Ok(())) = &res {
                let read_bytes = buf.filled().len().saturating_sub(before);
                if read_bytes > 0 {
                    self.bucket.consume(read_bytes);
                }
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
    #[cfg(all(target_os = "linux", feature = "zero_copy"))]
    fn underlying_socket(&mut self) -> Option<&mut tokio::net::TcpStream> {
        self.inner.underlying_socket()
    }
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
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl Stream for RateLimitedDatagram {
    type Item = UdpPacket;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        loop {
            if let Some(sleep) = self.sleep.as_mut() {
                if sleep.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                self.sleep = None;
            }

            if let Some(wait) = self.bucket.poll_acquire() {
                let mut sleep = Box::pin(tokio::time::sleep(wait));
                if sleep.as_mut().poll(cx).is_pending() {
                    self.sleep = Some(sleep);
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
        assert_eq!(parse_bandwidth_case_aware("4Mbps").unwrap(), 500_000);
        assert_eq!(parse_bandwidth_case_aware("3.5 Mbps").unwrap(), 437_500);
        assert_eq!(parse_bandwidth_case_aware("800Kbps").unwrap(), 100_000);
        assert_eq!(parse_bandwidth_case_aware("2MB/s").unwrap(), 2_000_000);
        assert_eq!(parse_bandwidth_case_aware("2MiB/s").unwrap(), 2_097_152);
        assert_eq!(parse_bandwidth_case_aware("500KBps").unwrap(), 500_000);
        assert_eq!(parse_bandwidth_case_aware("1024").unwrap(), 1024);
        assert!(parse_bandwidth_case_aware("invalid").is_err());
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

    #[tokio::test]
    async fn test_shared_token_bucket_throttles_concurrent_streams() {
        // 200 KB/s (burst ~ 64 KB). Two concurrent streams reading 128 KB each
        // (256 KB total) should take ~ (256 - 64) / 200 = ~0.96s.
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
            sleep: None,
        };
        let mut s2 = RateLimitedStream {
            inner: Box::new(crate::app::dispatcher::InstrumentedStreamWrapper::new(
                r2,
            )),
            bucket,
            sleep: None,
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
            elapsed >= Duration::from_millis(600),
            "expected shared throttling >= 600ms, got {elapsed:?}"
        );
    }
}
