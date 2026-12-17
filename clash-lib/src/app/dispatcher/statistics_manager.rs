use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, OnceLock, PoisonError, Weak,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
};

use chrono::Utc;
use memory_stats::memory_stats;
use portable_atomic::AtomicU64;
use serde::Serialize;
use tokio::{
    sync::{Mutex, Notify, RwLock, oneshot::Sender},
    task::JoinHandle,
};
use tokio_util::sync::{CancellationToken, DropGuard};
use tracing::warn;

use crate::{app::dns::ThreadSafeDNSResolver, session::Session};

/// Memory limit mode for the manager.
/// When memory exceeds the limit, connections are closed to reduce memory
/// usage instead of crashing the process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MemLimitMode {
    /// No memory limit.
    #[default]
    None,
    /// Soft limit: rejects new connections when exceeded while keeping existing
    /// ones alive.
    Soft,
    /// Hard limit: rejects new connections and evicts up to 20% of existing
    /// connections when the hard ratio is exceeded.
    Hard,
}

impl MemLimitMode {
    fn from_u8(v: u8) -> Self {
        match v {
            v if v == Self::Soft as u8 => Self::Soft,
            v if v == Self::Hard as u8 => Self::Hard,
            _ => Self::None,
        }
    }
}

/// Per-user traffic since the last drain.  Both upload and download are in
/// bytes.
#[derive(Serialize, Clone, Debug, Default)]
pub struct UserTraffic {
    pub upload: u64,
    pub download: u64,
}

#[derive(Serialize, Default)]
pub struct TrackerInfo {
    #[serde(rename = "id")]
    pub uuid: uuid::Uuid,
    #[serde(rename = "metadata")]
    pub session: HashMap<String, Box<dyn erased_serde::Serialize + Send + Sync>>,
    #[serde(rename = "upload")]
    pub upload_total: AtomicU64,
    #[serde(rename = "download")]
    pub download_total: AtomicU64,
    #[serde(rename = "start")]
    pub start_time: chrono::DateTime<Utc>,
    #[serde(rename = "chains")]
    pub proxy_chain: Vec<String>,
    #[serde(rename = "rule")]
    pub rule: String,
    #[serde(rename = "rulePayload")]
    pub rule_payload: String,

    #[serde(skip)]
    pub session_holder: Session,

    /// Per-user byte counters, separate from `upload_total`/`download_total`.
    /// Only incremented when `session_holder.inbound_user` is set.
    /// Swapped to 0 on drain — never touched by `snapshot()`.
    #[serde(skip)]
    pub user_upload: AtomicU64,
    #[serde(skip)]
    pub user_download: AtomicU64,
}

impl TrackerInfo {
    #[inline]
    fn shard_index(&self) -> usize {
        (self.uuid.as_bytes()[0] as usize) & (TRAFFIC_SHARDS - 1)
    }

    pub fn account_download(&self, mgr: &Manager, n: usize) {
        if n == 0 {
            return;
        }
        mgr.push_downloaded_sharded(self.shard_index(), n);
        self.download_total
            .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        if self.session_holder.inbound_user.is_some() {
            self.user_download
                .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        }
    }

    pub fn account_upload(&self, mgr: &Manager, n: usize) {
        if n == 0 {
            return;
        }
        mgr.push_uploaded_sharded(self.shard_index(), n);
        self.upload_total
            .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        if self.session_holder.inbound_user.is_some() {
            self.user_upload
                .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    download_total: u64,
    upload_total: u64,
    connections: Vec<TrackerInfo>,
    #[cfg(not(target_vendor = "apple"))]
    memory: usize,
}

type ConnectionMap = HashMap<uuid::Uuid, (Arc<TrackerInfo>, Option<Sender<()>>)>;

/// Lightweight record stored in the `closed_flows` ring buffer.
/// Unlike `TrackerInfo`, this does NOT hold `session_holder` (Session), the
/// biggest memory consumer per connection. This prevents the ring buffer from
/// retaining large objects after connections close, which was the root cause of
/// "memory keeps growing after speed test stops".
///
/// Fields are stored as concrete types (not trait objects) so callers can
/// access them directly without downcasting.
#[derive(Serialize, Clone)]
pub struct ClosedFlowInfo {
    #[serde(rename = "id")]
    pub uuid: uuid::Uuid,
    #[serde(rename = "upload")]
    pub upload_total: u64,
    #[serde(rename = "download")]
    pub download_total: u64,
    #[serde(rename = "start")]
    pub start_time: chrono::DateTime<Utc>,
    #[serde(rename = "chains")]
    pub proxy_chain: Vec<String>,
    #[serde(rename = "rule")]
    pub rule: String,
    #[serde(rename = "rulePayload")]
    pub rule_payload: String,
    /// Pre-extracted from Session for /flows API consumption.
    pub host: String,
    pub destination_port: u16,
    pub network: String,
    pub source_ip: String,
    /// How the connection entered the core (session type: "HTTP", "TUN", ...).
    pub inbound: String,
    pub country: Option<String>,
    pub asn: Option<String>,
}

impl ClosedFlowInfo {
    /// Create from a `TrackerInfo` by snapshotting atomic counters and
    /// extracting concrete fields from session_holder. The heavy
    /// `session_holder` is NOT carried over.
    pub fn from_tracker_info(info: &TrackerInfo) -> Self {
        Self {
            uuid: info.uuid,
            upload_total: info.upload_total.load(Ordering::Acquire),
            download_total: info.download_total.load(Ordering::Acquire),
            start_time: info.start_time,
            proxy_chain: info.proxy_chain.clone(),
            rule: info.rule.clone(),
            rule_payload: info.rule_payload.clone(),
            host: info.session_holder.destination.host(),
            destination_port: info.session_holder.destination.port(),
            network: match info.session_holder.network {
                crate::session::Network::Tcp => "tcp".to_string(),
                crate::session::Network::Udp => "udp".to_string(),
            },
            source_ip: info.session_holder.source.ip().to_string(),
            inbound: info.session_holder.typ.to_string(),
            country: info.session_holder.country.clone(),
            asn: info.session_holder.asn.clone(),
        }
    }
}

enum TickerState {
    Running {
        cancel_on_drop: DropGuard,
        task: JoinHandle<()>,
    },
    // Keep the handle here if the caller drops its stop future.
    Stopping(JoinHandle<()>),
    Stopped,
}

/// 128-byte cache-line padding to avoid false sharing on both 64B (x86_64)
/// and 128B (Apple Silicon / ARM64) cache lines.
#[repr(align(128))]
struct CachePadded<T>(T);

impl<T> std::ops::Deref for CachePadded<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

const TRAFFIC_SHARDS: usize = 16;

#[derive(Default)]
struct TrafficShard {
    upload_temp: AtomicU64,
    download_temp: AtomicU64,
}

pub struct Manager {
    connections: std::sync::Mutex<ConnectionMap>,
    /// Ring buffer of recently closed connections for the /flows API.
    /// Uses `ClosedFlowInfo` (lightweight) instead of `Arc<TrackerInfo>`
    /// to avoid retaining `Session` after close.
    closed_flows: std::sync::Mutex<ClosedFlows>,
    traffic_shards: [CachePadded<TrafficShard>; TRAFFIC_SHARDS],
    upload_blip: AtomicU64,
    download_blip: AtomicU64,
    upload_total: AtomicU64,
    download_total: AtomicU64,
    /// Bytes accumulated from **closed** connections, keyed by inbound_user.
    /// Drained (and reset) by [`Manager::drain_user_stats`].
    user_period_stats: std::sync::Mutex<HashMap<String, UserTraffic>>,
    /// Memory limit in bytes. 0 = unlimited.
    mem_limit_bytes: AtomicU64,
    /// Current memory limit mode.
    mem_limit_mode: AtomicU8,
    /// DNS resolver for clearing DNS caches under memory pressure.
    /// Stored as a `Weak` reference to allow the resolver graph to be dropped
    /// immediately when `RuntimeComponents` are replaced during reload.
    dns_resolver: RwLock<Option<Weak<dyn crate::app::dns::ClashResolver>>>,
    /// Hard-mode trigger ratio (e.g. 2.0 = trigger at 2x limit).
    /// Stored as the multiplier * 100 (200 = 2.0x) to fit in AtomicU64.
    /// 0 = Hard mode disabled (user prefers OOM kill over connection drop).
    mem_hard_ratio_x100: AtomicU64,
    /// Cached memory usage in bytes, periodically refreshed by the ticker.
    mem_usage_cached: AtomicU64,
    /// True while the background ticker is parked waiting for traffic.
    idle: CachePadded<AtomicBool>,
    activity_notify: Arc<Notify>,
    // Spawn after the manager has an Arc so the worker can upgrade its Weak.
    ticker: OnceLock<Mutex<TickerState>>,
}

struct ClosedFlows {
    ring: VecDeque<ClosedFlowInfo>,
    /// `experimental.closed-flows-cap` in the config.
    cap: usize,
}

impl ClosedFlows {
    const DEFAULT_CAP: usize = 50;

    fn trim(&mut self) {
        let excess = self.ring.len().saturating_sub(self.cap);
        self.ring.drain(..excess);
    }
}

/// Default hard-mode trigger: 2x the soft limit.
const DEFAULT_HARD_RATIO_X100: u64 = 200;
/// When Hard mode fires, close this fraction of connections (20%).
const HARD_CLOSE_FRACTION_NUM: u64 = 20;
const HARD_CLOSE_FRACTION_DEN: u64 = 100;

impl Manager {
    pub fn new() -> Arc<Self> {
        // Read memory limit from environment variable.
        // Format: CLASH_RS_MEM_LIMIT_MB=40  (soft limit, close oldest conns)
        //         CLASH_RS_MEM_LIMIT_MB=40:hard  (close all conns when
        // exceeded)
        let (limit_bytes, mode) = match std::env::var("CLASH_RS_MEM_LIMIT_MB") {
            Ok(val) => {
                let val = val.trim();
                let (num_str, mode) = if let Some(rest) = val.strip_suffix(":hard") {
                    (rest, MemLimitMode::Hard)
                } else if let Some(rest) = val.strip_suffix(":soft") {
                    (rest, MemLimitMode::Soft)
                } else {
                    (val, MemLimitMode::Soft)
                };
                match num_str.parse::<u64>() {
                    // Fix(2026-08-04): saturating to avoid u64 overflow on
                    // absurd values (mb * 1024 * 1024 overflows at mb >= 2^44).
                    Ok(mb) if mb > 0 => {
                        (mb.saturating_mul(1024).saturating_mul(1024), mode)
                    }
                    _ => (0, MemLimitMode::None),
                }
            }
            Err(_) => (0, MemLimitMode::None),
        };

        // Read optional hard-mode trigger ratio.
        // Format: CLASH_RS_MEM_HARD_RATIO=1.5  (trigger Hard at 1.5x limit)
        //         CLASH_RS_MEM_HARD_RATIO=0    (disable Hard mode entirely)
        // Default: 2.0 (Hard triggers at 2x limit)
        let hard_ratio_x100 = match std::env::var("CLASH_RS_MEM_HARD_RATIO") {
            Ok(val) => {
                let val = val.trim();
                match val.parse::<f64>() {
                    Ok(r) if r < 0.0 => DEFAULT_HARD_RATIO_X100,
                    Ok(0.0) => 0, // user explicitly disables Hard
                    // ratio < 1.0 is nonsensical: Hard mode (close existing
                    // conns) would trigger BEFORE Soft mode (reject new conns
                    // at 1x limit).  Clamp to default to avoid logic inversion.
                    Ok(r) if r < 1.0 => DEFAULT_HARD_RATIO_X100,
                    // Fix(2026-08-04): guard NaN/Inf (parse::<f64>("NaN") is
                    // Ok(NaN); (NaN*100) as u64 == 0 silently disabled Hard).
                    Ok(r) if r.is_finite() && r >= 1.0 => (r * 100.0).round() as u64,
                    Ok(_) => DEFAULT_HARD_RATIO_X100,
                    Err(_) => DEFAULT_HARD_RATIO_X100,
                }
            }
            Err(_) => DEFAULT_HARD_RATIO_X100,
        };

        let manager = Arc::new(Self {
            connections: Default::default(),
            closed_flows: std::sync::Mutex::new(ClosedFlows {
                ring: VecDeque::new(),
                cap: ClosedFlows::DEFAULT_CAP,
            }),
            traffic_shards: std::array::from_fn(|_| {
                CachePadded(TrafficShard::default())
            }),
            upload_blip: AtomicU64::new(0),
            download_blip: AtomicU64::new(0),
            upload_total: AtomicU64::new(0),
            download_total: AtomicU64::new(0),
            user_period_stats: Default::default(),
            mem_limit_bytes: AtomicU64::new(limit_bytes),
            mem_limit_mode: AtomicU8::new(mode as u8),
            dns_resolver: RwLock::new(None),
            mem_hard_ratio_x100: AtomicU64::new(hard_ratio_x100),
            mem_usage_cached: AtomicU64::new(0),
            idle: CachePadded(AtomicBool::new(false)),
            activity_notify: Arc::new(Notify::new()),
            ticker: OnceLock::new(),
        });
        manager.ticker.get_or_init(|| {
            let manager = Arc::downgrade(&manager);
            let cancel = CancellationToken::new();
            let cancel_on_drop = cancel.clone().drop_guard();
            let task = tokio::spawn(async move {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {}
                    () = Self::sample(manager) => {}
                }
            });
            Mutex::new(TickerState::Running {
                cancel_on_drop,
                task,
            })
        });
        manager
    }

    /// Returns the configured memory limit in bytes (0 = unlimited).
    pub fn memory_limit(&self) -> u64 {
        self.mem_limit_bytes.load(Ordering::Relaxed)
    }

    /// Called when a configuration takes over. `resolver` is the one whose
    /// caches are cleared under memory pressure.
    pub async fn activate(
        &self,
        resolver: &ThreadSafeDNSResolver,
        closed_flows_cap: Option<usize>,
    ) {
        *self.dns_resolver.write().await = Some(Arc::downgrade(resolver));
        let mut closed_flows = self.closed_flows.lock().unwrap();
        closed_flows.cap = closed_flows_cap.unwrap_or(ClosedFlows::DEFAULT_CAP);
        closed_flows.trim();
    }

    pub fn track(&self, info: Arc<TrackerInfo>, close_notify: Sender<()>) {
        // Memory pressure check: reject NEW connections when over limit.
        // Existing connections are kept alive (network stays up, just slower).
        // When memory drops below limit, new connections are accepted again.
        let limit = self.mem_limit_bytes.load(Ordering::Relaxed);
        if limit > 0 {
            let current = self.mem_usage_cached.load(Ordering::Relaxed);
            if current > limit {
                // Memory over limit - reject this new connection.
                // close_notify signals the connection to close immediately.
                let _ = close_notify.send(());
                warn!(
                    "memory pressure: {} bytes > {} limit, rejected new connection \
                     (existing conns kept alive)",
                    current, limit
                );
                return;
            }
        }

        let mut connections = self.connections.lock().unwrap();
        connections.insert(info.uuid, (info, Some(close_notify)));
        drop(connections);
        self.wake_if_idle();
    }

    /// Untrack a connection.
    /// When the connection has an inbound_user, its final byte counts are
    /// accumulated into `user_period_stats` so they survive connection close.
    pub fn untrack(&self, id: uuid::Uuid) {
        // Called in Drop, maybe while unwinding: must not panic on a poisoned
        // lock. Only one lock is held at a time.
        let removed = self
            .connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id);
        let Some((info, _)) = removed else {
            return;
        };

        let upload = info.user_upload.swap(0, Ordering::AcqRel);
        let download = info.user_download.swap(0, Ordering::AcqRel);
        if let Some(user) = &info.session_holder.inbound_user
            && (upload > 0 || download > 0)
        {
            let mut stats = self
                .user_period_stats
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let entry = stats.entry(user.clone()).or_default();
            entry.upload += upload;
            entry.download += download;
        }

        // The ring keeps a light record: holding on to the sessions made
        // memory grow.
        let flow = ClosedFlowInfo::from_tracker_info(&info);
        let mut closed_flows = self
            .closed_flows
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        closed_flows.ring.push_back(flow);
        closed_flows.trim();
    }

    /// Return `Arc<TrackerInfo>` for every currently-active connection.
    /// Unlike `snapshot()`, this preserves the full `session_holder` so
    /// callers can access destination, source, and network fields directly.
    pub fn active_connections_snapshot(&self) -> Vec<Arc<TrackerInfo>> {
        let conns = self.connections.lock().unwrap();
        conns.values().map(|(info, _)| info.clone()).collect()
    }

    /// Return a snapshot of recently closed connections.
    pub fn closed_flows_snapshot(&self) -> Vec<ClosedFlowInfo> {
        self.closed_flows
            .lock()
            .unwrap()
            .ring
            .iter()
            .cloned()
            .collect()
    }

    /// Return per-user traffic accumulated since the last call (for both closed
    /// and currently-active connections) and reset all counters.
    ///
    /// Called by the `/user-stats` REST endpoint so FAC can poll for deltas.
    pub fn drain_user_stats(&self) -> HashMap<String, UserTraffic> {
        // Drain the closed-connection accumulator.
        let mut result: HashMap<String, UserTraffic> = {
            let mut stats = self.user_period_stats.lock().unwrap();
            std::mem::take(&mut *stats)
        };

        // Include bytes from still-active connections by atomically swapping
        // their user counters to 0. upload_total/download_total are untouched
        // so /connections keeps seeing the correct cumulative values.
        let connections = self.connections.lock().unwrap();
        for (info, _) in connections.values() {
            if let Some(ref user) = info.session_holder.inbound_user {
                let upload = info.user_upload.swap(0, Ordering::AcqRel);
                let download = info.user_download.swap(0, Ordering::AcqRel);
                if upload > 0 || download > 0 {
                    let entry = result.entry(user.clone()).or_default();
                    entry.upload += upload;
                    entry.download += download;
                }
            }
        }

        result
    }

    pub fn close(&self, id: uuid::Uuid) {
        // Sent after unlocking: the woken connection locks this in `untrack`.
        let close_notify = self
            .connections
            .lock()
            .unwrap()
            .get_mut(&id)
            .and_then(|(_, close_notify)| close_notify.take());
        if let Some(close_notify) = close_notify {
            let _ = close_notify.send(());
        }
    }

    pub fn close_all(&self) {
        let close_notifies: Vec<_> = self
            .connections
            .lock()
            .unwrap()
            .values_mut()
            .filter_map(|(_, close_notify)| close_notify.take())
            .collect();
        for close_notify in close_notifies {
            let _ = close_notify.send(());
        }
    }

    #[inline]
    fn wake_if_idle(&self) {
        if self.idle.load(Ordering::Acquire)
            && self.idle.swap(false, Ordering::AcqRel)
        {
            self.activity_notify.notify_one();
        }
    }

    #[inline]
    fn push_uploaded_sharded(&self, shard: usize, n: usize) {
        self.traffic_shards[shard]
            .upload_temp
            .fetch_add(n as u64, Ordering::Relaxed);
        self.wake_if_idle();
    }

    #[inline]
    fn push_downloaded_sharded(&self, shard: usize, n: usize) {
        self.traffic_shards[shard]
            .download_temp
            .fetch_add(n as u64, Ordering::Relaxed);
        self.wake_if_idle();
    }

    fn drain_traffic_shards(&self) -> (u64, u64) {
        let mut up = 0u64;
        let mut down = 0u64;
        for shard in &self.traffic_shards {
            up = up.wrapping_add(shard.upload_temp.swap(0, Ordering::Relaxed));
            down = down.wrapping_add(shard.download_temp.swap(0, Ordering::Relaxed));
        }
        if up > 0 {
            self.upload_total.fetch_add(up, Ordering::Relaxed);
        }
        if down > 0 {
            self.download_total.fetch_add(down, Ordering::Relaxed);
        }
        (up, down)
    }

    fn has_pending_traffic(&self) -> bool {
        self.traffic_shards.iter().any(|s| {
            s.upload_temp.load(Ordering::Relaxed) > 0
                || s.download_temp.load(Ordering::Relaxed) > 0
        })
    }

    fn should_park(&self) -> bool {
        self.mem_limit_bytes.load(Ordering::Relaxed) == 0
            && self.upload_blip.load(Ordering::Relaxed) == 0
            && self.download_blip.load(Ordering::Relaxed) == 0
            && !self.has_pending_traffic()
            && self
                .connections
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty()
    }

    pub fn push_uploaded(&self, n: usize) {
        self.push_uploaded_sharded(0, n);
    }

    pub fn push_downloaded(&self, n: usize) {
        self.push_downloaded_sharded(0, n);
    }

    pub fn now(&self) -> (u64, u64) {
        (
            self.upload_blip.load(std::sync::atomic::Ordering::Relaxed),
            self.download_blip
                .load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    pub fn snapshot(&self) -> Snapshot {
        let mut connections = vec![];
        let infos: Vec<_> = {
            let conns = self.connections.lock().unwrap();
            conns.values().map(|(info, _)| info.clone()).collect()
        };
        for t in infos {
            connections.push(TrackerInfo {
                uuid: t.uuid,
                upload_total: AtomicU64::new(t.upload_total.load(Ordering::Acquire)),
                download_total: AtomicU64::new(
                    t.download_total.load(Ordering::Acquire),
                ),
                start_time: t.start_time,
                proxy_chain: t.proxy_chain.clone(),
                rule: t.rule.clone(),
                rule_payload: t.rule_payload.clone(),
                session: t.session_holder.as_map(),
                ..Default::default()
            });
        }

        let (pending_up, pending_down) = self.traffic_shards.iter().fold(
            (0u64, 0u64),
            |(up, down), shard| {
                (
                    up.wrapping_add(shard.upload_temp.load(Ordering::Relaxed)),
                    down.wrapping_add(shard.download_temp.load(Ordering::Relaxed)),
                )
            },
        );
        Snapshot {
            download_total: self
                .download_total
                .load(std::sync::atomic::Ordering::Relaxed)
                .wrapping_add(pending_down),
            upload_total: self
                .upload_total
                .load(std::sync::atomic::Ordering::Relaxed)
                .wrapping_add(pending_up),
            connections,
            #[cfg(not(target_vendor = "apple"))]
            memory: self.memory_usage(),
        }
    }

    pub fn memory_usage(&self) -> usize {
        memory_stats().map(|x| x.physical_mem).unwrap_or(0)
    }

    /// Test helper: directly populate `user_period_stats` to simulate closed
    /// connections without going through the full `Tracker` machinery.
    #[cfg(test)]
    pub fn inject_closed_user_bytes(&self, user: &str, upload: u64, download: u64) {
        let mut stats = self.user_period_stats.lock().unwrap();
        let entry = stats.entry(user.to_string()).or_default();
        entry.upload += upload;
        entry.download += download;
    }

    /// Stop the background ticker, release its DNS reference and wait for exit.
    pub async fn stop(&self) {
        let Some(ticker) = self.ticker.get() else {
            return;
        };
        let mut ticker = ticker.lock().await;
        *ticker = match std::mem::replace(&mut *ticker, TickerState::Stopped) {
            TickerState::Running {
                cancel_on_drop,
                task,
            } => {
                drop(cancel_on_drop);
                TickerState::Stopping(task)
            }
            state => state,
        };

        *self.dns_resolver.write().await = None;
        if let TickerState::Stopping(task) = &mut *ticker {
            if let Err(e) = task.await {
                warn!("statistics ticker failed: {e}");
            }
            *ticker = TickerState::Stopped;
        }
    }

    async fn sample(manager: Weak<Self>) {
        // Memory check runs every 5 seconds (not every 1s) to reduce CPU load.
        // Traffic blip still updates every 1s while active, and parks with
        // zero wakeups when idle.
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(1));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut mem_check_counter: u32 = 0;
        loop {
            let Some(mgr) = manager.upgrade() else {
                return;
            };
            if mgr.should_park() {
                mgr.idle.store(true, Ordering::Release);
                if mgr.should_park() {
                    let notified = mgr.activity_notify.clone().notified_owned();
                    drop(mgr);
                    notified.await;
                    let Some(mgr) = manager.upgrade() else {
                        return;
                    };
                    mgr.idle.store(false, Ordering::Release);
                    drop(mgr);
                    ticker.reset();
                    mem_check_counter = 0;
                } else {
                    mgr.idle.store(false, Ordering::Release);
                    drop(mgr);
                }
            } else {
                drop(mgr);
            }

            ticker.tick().await;
            let Some(mgr) = manager.upgrade() else {
                return;
            };
            let (up, down) = mgr.drain_traffic_shards();
            mgr.upload_blip.store(up, Ordering::Relaxed);
            mgr.download_blip.store(down, Ordering::Relaxed);

            // Memory pressure check every 5 seconds
            mem_check_counter += 1;
            if mem_check_counter >= 5 {
                mem_check_counter = 0;
                mgr.check_memory_pressure().await;
            }
        }
    }

    /// Check memory usage and take action if over the limit.
    ///
    /// Strategy (network stays up, just slower):
    /// - New connections are rejected in `track()` when over limit (soft &
    ///   hard)
    /// - Soft mode: only reject new connections, keep all existing alive
    /// - Hard mode: also close existing connections when severely over limit
    ///   (2x) to prevent OOM crash. This is last-resort, only triggers at 2x
    ///   limit.
    ///
    /// When memory drops below limit, all restrictions auto-clear.
    ///
    /// **Business-layer cache cleanup** (both modes, when over 1x limit):
    /// - Clear `closed_flows` ring buffer (frees TrackerInfo with Session
    ///   strings)
    /// - Clear DNS reverse_lookup_cache via injected resolver
    ///
    /// This releases references so jemalloc can reclaim pages (with short
    /// decay_ms configured in main.rs, pages return to OS within ~1
    /// second).
    async fn check_memory_pressure(&self) {
        let limit = self.mem_limit_bytes.load(Ordering::Relaxed);
        if limit == 0 {
            return;
        }

        let current = self.memory_usage();
        self.mem_usage_cached
            .store(current as u64, Ordering::Relaxed);
        // Fix(2026-08-04): keep u64 on 32-bit targets (`as usize` truncates
        // limits >= 4GiB to 0).
        let limit_u64 = limit;

        // --- Business-layer cache cleanup (both modes, when over 1x limit) ---
        // Free references so jemalloc can reclaim pages.  This is the primary
        // mechanism for RSS reduction: without freeing the objects, no amount
        // of allocator tuning will help.
        if (current as u64) > limit_u64 {
            // 1. Clear closed_flows ring buffer (biggest business-layer cache)
            {
                let ring =
                    std::mem::take(&mut self.closed_flows.lock().unwrap().ring);
                let freed = ring.len();
                if freed > 0 {
                    drop(ring);
                    warn!(
                        "memory pressure: cleared {} closed_flows entries ({} \
                         bytes > {} limit)",
                        freed, current, limit_u64
                    );
                }
            }

            // 2. Clear DNS caches (reverse_lookup_cache & lru_cache)
            // Fix(2026-08-04): upgrade Weak resolver ref before .await to avoid
            // holding the read lock across the async boundary, which can
            // deadlock activate().
            {
                let guard = self.dns_resolver.read().await;
                let resolver_opt = guard.as_ref().and_then(|w| w.upgrade());
                drop(guard);
                if let Some(r) = resolver_opt {
                    r.clear_cache().await;
                }
            }
        }

        // --- Existing-connection closure (Hard mode only, at configurable
        // ratio) ---
        let mode =
            MemLimitMode::from_u8(self.mem_limit_mode.load(Ordering::Relaxed));
        let ratio_x100 = self.mem_hard_ratio_x100.load(Ordering::Relaxed);
        match mode {
            MemLimitMode::None | MemLimitMode::Soft => {
                // Soft mode: never close existing connections.
                // New connections are already rejected in track().
            }
            MemLimitMode::Hard if ratio_x100 == 0 => {
                // User explicitly disabled Hard mode
                // (CLASH_RS_MEM_HARD_RATIO=0). They prefer OOM
                // kill over forced connection drop.
            }
            MemLimitMode::Hard => {
                // Hard mode: close some existing connections when memory
                // exceeds the configured ratio (default 2x) of
                // the limit.
                //
                // Re-read memory AFTER cache cleanup above: clearing
                // closed_flows / DNS caches frees references, and while
                // jemalloc decay takes time, the dropped allocations themselves
                // are immediate.  Using the stale pre-cleanup value would risk
                // closing connections that are no longer necessary.
                let current = self.memory_usage();
                // Fix(2026-08-04): clamp u128 -> usize (32-bit safety).
                let threshold = ((limit_u64 as u128 * ratio_x100 as u128 / 100)
                    .min(usize::MAX as u128))
                    as usize;
                if current <= threshold {
                    return;
                }

                // --- Phase 1: hold the lock only to collect candidates ---
                // We must NOT call close_notify.send() while holding the
                // connections lock: send() can block (if the receiver is slow
                // or dropped), which would stall the entire routing table and
                // freeze all new connections.  Read-decide-remove under the
                // lock, then drop the lock before signaling.
                let (count, to_close, mut pending_close) = {
                    let mut connections = self.connections.lock().unwrap();
                    let count = connections.len() as u64;
                    if count == 0 {
                        return;
                    }

                    // Smart eviction: prioritize closing connections that are
                    // (a) UDP (cheaper to reconnect — P2P/QUIC retransmit)
                    // (b) idle (lowest total bytes transferred)
                    // This avoids killing active TCP streams (SSH, video,
                    // downloads).
                    let mut candidates: Vec<(uuid::Uuid, u64, bool)> = connections
                        .iter()
                        .filter(|(_, (_, close_notify_opt))| {
                            close_notify_opt.is_some()
                        })
                        .map(|(id, (info, _))| {
                            let bytes = info.upload_total.load(Ordering::Relaxed)
                                + info.download_total.load(Ordering::Relaxed);
                            let is_udp = info.session_holder.network
                                == crate::session::Network::Udp;
                            (*id, bytes, is_udp)
                        })
                        .collect();
                    // Sort: UDP first (evict before TCP), then by ascending
                    // bytes (idle before active).  Stable
                    // sort keeps insertion order
                    // for ties (older connections evicted first).
                    candidates.sort_by(|a, b| {
                        // UDP (true) sorts before TCP (false)
                        b.2.cmp(&a.2).then_with(|| a.1.cmp(&b.1))
                    });

                    // Close only the bottom 20% (not 50%) to keep network
                    // partially up — gives the system room to recover.
                    // .max(1) guarantees we always evict at least one
                    // connection when triggered (avoids the integer-division
                    // trap where 2 * 20 / 100 == 0).
                    let to_close = (count * HARD_CLOSE_FRACTION_NUM
                        / HARD_CLOSE_FRACTION_DEN)
                        .max(1) as usize;

                    // Take the close notifiers WITHOUT removing the connection
                    // entries from the map. When the connection tasks receive
                    // close_notify, they terminate and invoke `untrack(id)`
                    // naturally on drop, which finalizes their full byte counts
                    // in /flows and /user-stats after traffic has completely
                    // stopped.
                    let mut pending: Vec<Sender<()>> = Vec::with_capacity(to_close);
                    for (id, ..) in candidates {
                        if pending.len() >= to_close {
                            break;
                        }
                        if let Some((_, close_notify_opt)) = connections.get_mut(&id)
                            && let Some(close_notify) = close_notify_opt.take()
                        {
                            pending.push(close_notify);
                        }
                    }
                    (count, to_close, pending)
                };
                // --- Lock released ---

                // --- Phase 2: signal closure outside the lock ---
                let mut closed = 0u64;
                for close_notify in pending_close.drain(..) {
                    let _ = close_notify.send(());
                    closed += 1;
                }

                if closed > 0 {
                    warn!(
                        "memory pressure SEVERE: {} bytes > {}x{} limit, \
                         smart-evicted {}/{} connections (target {}, UDP+idle \
                         first, hard mode)",
                        current, ratio_x100, limit_u64, closed, count, to_close
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn ticker_resumes_interrupted_stop_and_stops_sampling() {
        use std::time::Duration;

        let mgr = Manager::new();
        let resolver: ThreadSafeDNSResolver =
            Arc::new(crate::app::dns::MockClashResolver::new());
        mgr.activate(&resolver, None).await;
        mgr.push_uploaded(4);
        mgr.push_downloaded(9);
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(mgr.now(), (4, 9));

        let dns_resolver = mgr.dns_resolver.write().await;
        {
            let mut stop = std::pin::pin!(mgr.stop());
            assert!(futures::poll!(&mut stop).is_pending());
        }
        let ticker = mgr.ticker.get().unwrap();
        assert!(matches!(*ticker.lock().await, TickerState::Stopping(_)));
        drop(dns_resolver);

        tokio::join!(mgr.stop(), mgr.stop());
        assert!(matches!(*ticker.lock().await, TickerState::Stopped));
        assert!(mgr.dns_resolver.read().await.is_none());

        mgr.push_uploaded(2);
        mgr.push_downloaded(3);
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(mgr.now(), (4, 9));
        let snapshot = mgr.snapshot();
        assert_eq!((snapshot.upload_total, snapshot.download_total), (6, 12));
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_manager_wakes_idle_ticker() {
        let mgr = Manager::new();
        let weak = Arc::downgrade(&mgr);
        let task = match &*mgr.ticker.get().unwrap().lock().await {
            TickerState::Running { task, .. } => task.abort_handle(),
            _ => panic!("a new statistics manager must have a running ticker"),
        };
        tokio::task::yield_now().await;
        drop(mgr);

        assert!(weak.upgrade().is_none());
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        assert!(task.is_finished());
    }

    #[tokio::test]
    async fn activation_trims_closed_flows() {
        let mgr = Manager::new();
        let resolver: ThreadSafeDNSResolver =
            Arc::new(crate::app::dns::MockClashResolver::new());
        for id in 1..=3 {
            let uuid = uuid::Uuid::from_u128(id);
            let info = TrackerInfo {
                uuid,
                ..Default::default()
            };
            let (close, _closed) = tokio::sync::oneshot::channel();
            mgr.track(Arc::new(info), close);
            mgr.untrack(uuid);
        }
        assert_eq!(mgr.closed_flows_snapshot().len(), 3);

        mgr.activate(&resolver, Some(2)).await;
        assert_eq!(mgr.closed_flows_snapshot().len(), 2);
    }

    #[test]
    fn memory_limit_mode_round_trips() {
        for mode in [MemLimitMode::Hard, MemLimitMode::Soft, MemLimitMode::None] {
            assert_eq!(MemLimitMode::from_u8(mode as u8), mode);
        }
    }

    #[tokio::test]
    async fn test_drain_user_stats_empty() {
        let mgr = Manager::new();
        let stats = mgr.drain_user_stats();
        assert!(stats.is_empty(), "fresh manager should have no user stats");
    }

    #[tokio::test]
    async fn test_drain_user_stats_returns_closed_connection_bytes() {
        let mgr = Manager::new();
        mgr.inject_closed_user_bytes("user1", 1000, 2000);

        let stats = mgr.drain_user_stats();
        let u = stats.get("user1").expect("user1 not found");
        assert_eq!(u.upload, 1000);
        assert_eq!(u.download, 2000);
    }

    #[tokio::test]
    async fn test_drain_user_stats_resets_on_read() {
        let mgr = Manager::new();
        mgr.inject_closed_user_bytes("user1", 500, 750);

        let first = mgr.drain_user_stats();
        assert!(!first.is_empty());

        let second = mgr.drain_user_stats();
        assert!(
            second.is_empty(),
            "second drain should be empty after reset"
        );
    }

    #[tokio::test]
    async fn test_drain_user_stats_multiple_users() {
        let mgr = Manager::new();
        mgr.inject_closed_user_bytes("alice", 100, 200);
        mgr.inject_closed_user_bytes("bob", 300, 400);

        let stats = mgr.drain_user_stats();
        assert_eq!(stats.len(), 2);
        assert_eq!(stats["alice"].upload, 100);
        assert_eq!(stats["alice"].download, 200);
        assert_eq!(stats["bob"].upload, 300);
        assert_eq!(stats["bob"].download, 400);
    }

    #[tokio::test]
    async fn test_drain_user_stats_accumulates_across_connections() {
        let mgr = Manager::new();
        // Same user closes two separate connections before a drain.
        mgr.inject_closed_user_bytes("user1", 100, 200);
        mgr.inject_closed_user_bytes("user1", 50, 80);

        let stats = mgr.drain_user_stats();
        let u = stats.get("user1").expect("user1 not found");
        assert_eq!(u.upload, 150, "upload should be sum of both connections");
        assert_eq!(
            u.download, 280,
            "download should be sum of both connections"
        );
    }
}
