use std::{collections::HashMap, sync::Arc, time::Duration};

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

const CACHE_FLUSH_COALESCE_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
struct FakeIpMappings {
    #[serde(default)]
    ip_to_host: HashMap<String, String>,
    #[serde(default)]
    host_to_ip: HashMap<String, String>,
}

impl FakeIpMappings {
    fn insert(&mut self, ip: &str, host: &str) -> bool {
        if self.ip_to_host.get(ip).map(String::as_str) == Some(host)
            && self.host_to_ip.get(host).map(String::as_str) == Some(ip)
        {
            return false;
        }
        if let Some(old_host) = self.ip_to_host.insert(ip.into(), host.into())
            && old_host != host
            && self.host_to_ip.get(&old_host).is_some_and(|old| old == ip)
        {
            self.host_to_ip.remove(&old_host);
        }
        if let Some(old_ip) = self.host_to_ip.insert(host.into(), ip.into())
            && old_ip != ip
            && self.ip_to_host.get(&old_ip).is_some_and(|old| old == host)
        {
            self.ip_to_host.remove(&old_ip);
        }
        true
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
struct Db {
    #[serde(default)]
    selected: HashMap<String, String>,
    // Keep the existing top-level IPv4 maps readable across upgrades.
    #[serde(flatten)]
    fake_ipv4: FakeIpMappings,
    #[serde(default)]
    fake_ipv6: FakeIpMappings,
    #[serde(default)]
    smart_stats: HashMap<String, crate::proxy::group::smart::state::SmartStateData>,
    #[serde(default)]
    smart_policy_priority: HashMap<String, String>,
}

impl Db {
    fn fake_ips(&self, ipv6: bool) -> &FakeIpMappings {
        if ipv6 {
            &self.fake_ipv6
        } else {
            &self.fake_ipv4
        }
    }

    fn fake_ips_mut(&mut self, ipv6: bool) -> &mut FakeIpMappings {
        if ipv6 {
            &mut self.fake_ipv6
        } else {
            &mut self.fake_ipv4
        }
    }
}

/// What the `profile` section asks to keep across restarts.
#[derive(Clone, Copy)]
pub(crate) struct Persistence {
    pub selected: bool,
    pub fake_ip: bool,
    pub smart_stats: bool,
}

impl Persistence {
    fn any(self) -> bool {
        self.selected || self.fake_ip || self.smart_stats
    }
}

#[derive(Clone)]
pub struct ThreadSafeCacheFile {
    store: Arc<tokio::sync::RwLock<CacheFile>>,
    dirty_notify: Arc<Notify>,
    writer_handle: Arc<tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>>,
    cancel_token: CancellationToken,
}

impl ThreadSafeCacheFile {
    pub fn new(path: &str, store_selected: bool) -> Self {
        Self::with_persistence(
            path,
            Persistence {
                selected: store_selected,
                fake_ip: false,
                smart_stats: true,
            },
        )
    }

    pub(crate) fn with_persistence(path: &str, persist: Persistence) -> Self {
        Self::new_with_flush_interval(path, persist, CACHE_FLUSH_COALESCE_INTERVAL)
    }

    fn new_with_flush_interval(
        path: &str,
        persist: Persistence,
        flush_interval: Duration,
    ) -> Self {
        let initial = CacheFile::new(path, persist);
        let initially_dirty = initial.dirty;
        let store = Arc::new(tokio::sync::RwLock::new(initial));
        let dirty_notify = Arc::new(Notify::new());
        let cancel_token = CancellationToken::new();

        if initially_dirty {
            dirty_notify.notify_one();
        }

        let handle = if persist.any() {
            let weak_store = Arc::downgrade(&store);
            let notify_clone = dirty_notify.clone();
            let cancel_clone = cancel_token.clone();
            Some(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel_clone.cancelled() => {
                            if let Some(store) = weak_store.upgrade() {
                                Self::flush_store(&store, &notify_clone).await;
                            }
                            break;
                        }
                        _ = notify_clone.notified() => {
                            // Coalesce burst mutations into a single flash write
                            // while sleeping completely idle when nothing changes.
                            tokio::select! {
                                _ = cancel_clone.cancelled() => {
                                    if let Some(store) = weak_store.upgrade() {
                                        Self::flush_store(&store, &notify_clone).await;
                                    }
                                    break;
                                }
                                _ = tokio::time::sleep(flush_interval) => {}
                            }
                            let Some(store) = weak_store.upgrade() else {
                                break;
                            };
                            Self::flush_store(&store, &notify_clone).await;
                        }
                    }
                }
            }))
        } else {
            None
        };

        Self {
            store,
            dirty_notify,
            writer_handle: Arc::new(tokio::sync::Mutex::new(handle)),
            cancel_token,
        }
    }

    async fn flush_store(
        store: &tokio::sync::RwLock<CacheFile>,
        dirty_notify: &Notify,
    ) {
        // One at a time, so that this also waits for a write under way. During
        // a reload, two profiles may write the same file.
        static FLUSHING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let flushing = FLUSHING.lock().await;
        let (path, persist, mut db) = {
            let mut w = store.write().await;
            if !w.persist.any() || !std::mem::take(&mut w.dirty) {
                return;
            }
            (w.path.clone(), w.persist, w.db.clone())
        };
        let written = tokio::task::spawn_blocking(move || {
            let _flushing = flushing;
            // What this profile doesn't keep may have changed since it was
            // read.
            if let Ok(s) = std::fs::read_to_string(&path)
                && let Ok(saved) = serde_yaml::from_str::<Db>(&s)
            {
                if !persist.selected {
                    db.selected = saved.selected;
                }
                if !persist.fake_ip {
                    db.fake_ipv4 = saved.fake_ipv4;
                    db.fake_ipv6 = saved.fake_ipv6;
                }
                if !persist.smart_stats {
                    db.smart_stats = saved.smart_stats;
                }
            }
            let s = serde_yaml::to_string(&db).map_err(std::io::Error::other)?;
            crate::common::utils::write_atomic(
                std::path::Path::new(&path),
                s.as_bytes(),
            )
        })
        .await
        .unwrap_or_else(|e| Err(std::io::Error::other(e)));
        if let Err(e) = written {
            error!("failed to write cache file: {}", e);
            // Retry next time.
            store.write().await.dirty = true;
            dirty_notify.notify_one();
        }
    }

    /// Writes unsaved changes to the file immediately without stopping the
    /// background writer task (e.g. before config reload reads `cache.db`).
    pub(crate) async fn flush(&self) {
        Self::flush_store(&self.store, &self.dirty_notify).await;
    }

    /// Cancel the background writer task, wait for any in-flight write to
    /// finish, and flush any remaining dirty changes before returning.
    pub async fn stop(&self) {
        self.cancel_token.cancel();
        let handle = self.writer_handle.lock().await.take();
        if let Some(handle) = handle {
            let _ = handle.await;
        }
        self.flush().await;
    }

    /// Write access to the db that marks it for the next flush.
    #[cfg(test)]
    async fn db_mut(&self) -> tokio::sync::RwLockMappedWriteGuard<'_, Db> {
        let guard = tokio::sync::RwLockWriteGuard::map(self.store.write().await, |c| {
            c.dirty = true;
            &mut c.db
        });
        self.dirty_notify.notify_one();
        guard
    }

    pub async fn set_selected(&self, group: &str, server: &str) {
        let changed = {
            let mut g = self.store.write().await;
            g.persist.selected && g.set_selected(group, server)
        };
        if changed {
            self.dirty_notify.notify_one();
        }
    }

    pub async fn get_selected(&self, group: &str) -> Option<String> {
        let g = self.store.read().await;
        if g.persist.selected {
            g.db.selected.get(group).cloned()
        } else {
            None
        }
    }

    #[allow(dead_code)]
    pub async fn get_selected_map(&self) -> HashMap<String, String> {
        let g = self.store.read().await;
        if g.persist.selected {
            g.get_selected_map()
        } else {
            HashMap::new()
        }
    }

    pub(crate) async fn set_fake_ip(&self, ip: std::net::IpAddr, host: &str) {
        let changed = {
            let mut g = self.store.write().await;
            let changed = g
                .db
                .fake_ips_mut(ip.is_ipv6())
                .insert(&ip.to_string(), host);
            if changed {
                g.dirty = true;
            }
            changed && g.persist.fake_ip
        };
        if changed {
            self.dirty_notify.notify_one();
        }
    }

    pub(crate) async fn fake_ip_for(
        &self,
        host: &str,
        ipv6: bool,
    ) -> Option<std::net::IpAddr> {
        let db = self.store.read().await;
        let mappings = db.db.fake_ips(ipv6);
        let ip = mappings.host_to_ip.get(host)?;
        if mappings.ip_to_host.get(ip)? != host {
            return None;
        }
        ip.parse().ok()
    }

    pub(crate) async fn fake_host_for(
        &self,
        ip: std::net::IpAddr,
    ) -> Option<String> {
        let db = self.store.read().await;
        let mappings = db.db.fake_ips(ip.is_ipv6());
        let ip = ip.to_string();
        let host = mappings.ip_to_host.get(&ip)?;
        (mappings.host_to_ip.get(host) == Some(&ip)).then(|| host.clone())
    }

    pub(crate) async fn flush_fake_ip_family(&self, ipv6: bool) {
        let changed = {
            let mut g = self.store.write().await;
            let mappings = g.db.fake_ips_mut(ipv6);
            if mappings.ip_to_host.is_empty() && mappings.host_to_ip.is_empty() {
                false
            } else {
                *mappings = FakeIpMappings::default();
                g.dirty = true;
                g.persist.fake_ip
            }
        };
        if changed {
            self.dirty_notify.notify_one();
        }
    }

    /// Store smart proxy group statistics
    pub async fn set_smart_stats(
        &self,
        group_name: &str,
        stats: crate::proxy::group::smart::state::SmartStateData,
    ) {
        let changed = {
            let mut g = self.store.write().await;
            g.persist.smart_stats && g.set_smart_stats(group_name, stats)
        };
        if changed {
            self.dirty_notify.notify_one();
        }
    }

    /// Get smart proxy group statistics
    pub async fn get_smart_stats(
        &self,
        group_name: &str,
    ) -> Option<crate::proxy::group::smart::state::SmartStateData> {
        let g = self.store.read().await;
        if g.persist.smart_stats {
            g.get_smart_stats(group_name)
        } else {
            None
        }
    }
}

struct CacheFile {
    db: Db,
    /// Changed since the last flush.
    dirty: bool,
    path: String,
    persist: Persistence,
}

impl CacheFile {
    pub fn new(path: &str, persist: Persistence) -> Self {
        // A corrupt file is replaced on the first flush.
        let (db, dirty) = match std::fs::read_to_string(path) {
            Ok(s) => match serde_yaml::from_str(&s) {
                Ok(db) => (db, false),
                Err(e) => {
                    error!(
                        "failed to parse cache file: {}, initializing a new one",
                        e
                    );
                    (Db::default(), true)
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                info!("cache file `{}` not found, initializing a new one", path);
                (Db::default(), false)
            }
            Err(e) => {
                warn!("failed to read cache file: {}, initializing a new one", e);
                // e.g. invalid UTF-8; a missing file stays unwritten until used
                (Db::default(), e.kind() == std::io::ErrorKind::InvalidData)
            }
        };

        Self {
            db,
            dirty,
            path: path.to_owned(),
            persist,
        }
    }

    pub fn set_selected(&mut self, group: &str, server: &str) -> bool {
        if self.db.selected.get(group).map(String::as_str) == Some(server) {
            return false;
        }
        self.dirty = true;
        self.db
            .selected
            .insert(group.to_string(), server.to_string());
        true
    }

    pub fn get_selected_map(&self) -> HashMap<String, String> {
        self.db.selected.clone()
    }

    pub fn set_smart_stats(
        &mut self,
        group_name: &str,
        stats: crate::proxy::group::smart::state::SmartStateData,
    ) -> bool {
        if self.db.smart_stats.get(group_name) == Some(&stats) {
            return false;
        }
        self.dirty = true;
        self.db.smart_stats.insert(group_name.to_string(), stats);
        true
    }

    pub fn get_smart_stats(
        &self,
        group_name: &str,
    ) -> Option<crate::proxy::group::smart::state::SmartStateData> {
        self.db.smart_stats.get(group_name).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_persist() -> Persistence {
        Persistence {
            selected: true,
            fake_ip: false,
            smart_stats: true,
        }
    }

    #[tokio::test]
    async fn does_not_write_when_clean() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("cache.db");
        let path_str = path.to_string_lossy();

        let cache = ThreadSafeCacheFile::new_with_flush_interval(
            &path_str,
            test_persist(),
            Duration::from_millis(20),
        );

        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            !path.exists(),
            "clean cache must not create or write cache.db"
        );

        cache.stop().await;
        assert!(
            !path.exists(),
            "stopping a clean cache must not write cache.db"
        );
        Ok(())
    }

    #[tokio::test]
    async fn writes_once_when_dirty_and_skips_redundant_writes() -> anyhow::Result<()>
    {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("cache.db");
        let path_str = path.to_string_lossy();

        let cache = ThreadSafeCacheFile::new_with_flush_interval(
            &path_str,
            test_persist(),
            Duration::from_millis(30),
        );

        cache.set_selected("PROXY", "node-a").await;
        tokio::time::sleep(Duration::from_millis(80)).await;

        assert!(path.exists(), "dirty cache should be flushed to disk");
        let mtime1 = std::fs::metadata(&path)?.modified()?;

        // Setting the exact same value should not mark dirty or rewrite disk.
        tokio::time::sleep(Duration::from_millis(30)).await;
        cache.set_selected("PROXY", "node-a").await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        let mtime2 = std::fs::metadata(&path)?.modified()?;
        assert_eq!(
            mtime1, mtime2,
            "unchanged selection must not trigger redundant write"
        );

        // Changing the value and calling stop() flushes immediately without
        // waiting for the coalesce interval.
        cache.set_selected("PROXY", "node-b").await;
        cache.stop().await;

        let reloaded = CacheFile::new(&path_str, test_persist());
        assert_eq!(
            reloaded.db.selected.get("PROXY").map(String::as_str),
            Some("node-b")
        );
        Ok(())
    }

    #[tokio::test]
    async fn set_smart_stats_skips_redundant_write_when_unchanged()
    -> anyhow::Result<()> {
        use crate::proxy::group::smart::state::SmartStateData;

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("cache.db");
        let path_str = path.to_string_lossy();

        let cache = ThreadSafeCacheFile::new_with_flush_interval(
            &path_str,
            test_persist(),
            Duration::from_millis(20),
        );

        let mut stats = SmartStateData::default();
        stats
            .penalty
            .insert("node-a".to_string(), Default::default());
        cache.set_smart_stats("smart-group", stats.clone()).await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(path.exists(), "changed smart_stats should flush to disk");
        let mtime1 = std::fs::metadata(&path)?.modified()?;

        // Storing identical stats again must not trigger another disk write.
        tokio::time::sleep(Duration::from_millis(30)).await;
        cache.set_smart_stats("smart-group", stats).await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        let mtime2 = std::fs::metadata(&path)?.modified()?;
        assert_eq!(
            mtime1, mtime2,
            "identical smart_stats must not rewrite cache.db"
        );

        cache.stop().await;
        Ok(())
    }

    #[tokio::test]
    async fn stop_serializes_with_inflight_background_flush() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("cache.db");
        let path_str = path.to_string_lossy();

        for i in 0..20 {
            let cache = ThreadSafeCacheFile::new_with_flush_interval(
                &path_str,
                test_persist(),
                Duration::from_millis(1),
            );
            let expected = format!("node-{i}");
            cache.set_selected("PROXY", &format!("old-{i}")).await;
            tokio::time::sleep(Duration::from_millis(1)).await;
            cache.set_selected("PROXY", &expected).await;
            cache.stop().await;

            let raw = std::fs::read_to_string(&path)?;
            let parsed: Db = serde_yaml::from_str(&raw)?;
            assert_eq!(
                parsed.selected.get("PROXY").map(String::as_str),
                Some(expected.as_str()),
                "iteration {i}: stop() must persist latest value without race"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn flush_persists_before_reload_and_keeps_writer_alive()
    -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("cache.db");
        let path_str = path.to_string_lossy();

        let cache = ThreadSafeCacheFile::new_with_flush_interval(
            &path_str,
            test_persist(),
            Duration::from_secs(60),
        );

        cache.set_selected("PROXY", "node-before-reload").await;
        cache.flush().await;

        let reloaded = CacheFile::new(&path_str, test_persist());
        assert_eq!(
            reloaded.db.selected.get("PROXY").map(String::as_str),
            Some("node-before-reload")
        );

        cache.set_selected("PROXY", "node-after-failed-reload").await;
        cache.stop().await;

        let reloaded2 = CacheFile::new(&path_str, test_persist());
        assert_eq!(
            reloaded2.db.selected.get("PROXY").map(String::as_str),
            Some("node-after-failed-reload")
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn cache_writer_skips_clean_db_and_replaces_atomically()
    -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("cache.yaml");
        let path_str = path.to_string_lossy();
        let cache = ThreadSafeCacheFile::new(&path_str, true);
        tokio::task::yield_now().await;
        tokio::time::advance(std::time::Duration::from_secs(11)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(!path.exists(), "unchanged cache must not be written");

        cache.set_selected("group", "server").await;
        tokio::task::yield_now().await;
        tokio::time::advance(std::time::Duration::from_secs(10)).await;
        tokio::time::resume();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while ThreadSafeCacheFile::new(&path_str, true)
                .get_selected("group")
                .await
                .is_none()
            {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await?;
        assert_eq!(std::fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn flush_saves_at_once_if_the_profile_asks_to() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        for stored in [false, true] {
            let path = dir.path().join(format!("{stored}.yaml"));
            let path = path.to_string_lossy();
            let cache = ThreadSafeCacheFile::with_persistence(
                &path,
                Persistence {
                    selected: stored,
                    fake_ip: false,
                    smart_stats: false,
                },
            );
            cache.set_selected("group", "server").await;
            cache
                .db_mut()
                .await
                .fake_ipv4
                .ip_to_host
                .insert("198.18.0.2".into(), "host".into());
            cache.flush().await;
            let selected = ThreadSafeCacheFile::new(&path, true)
                .get_selected("group")
                .await;
            assert_eq!(selected.is_some(), stored);
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn fake_ip_cache_reopens_legacy_and_dual_stack_leases()
    -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("cache.yaml");
        let path_str = path.to_string_lossy();
        let host = "cdn.example";
        let v4: std::net::IpAddr = "198.18.0.5".parse()?;
        let v6: std::net::IpAddr = "fdfe:dcba:9876::4".parse()?;
        std::fs::write(
            &path,
            "ip_to_host: {198.18.0.5: cdn.example}\nhost_to_ip: {cdn.example: \
             198.18.0.5}",
        )?;
        let open = || ThreadSafeCacheFile::new(&path_str, false);
        let cache = ThreadSafeCacheFile::with_persistence(
            &path_str,
            Persistence {
                selected: false,
                fake_ip: true,
                smart_stats: false,
            },
        );
        assert_eq!(cache.fake_ip_for(host, false).await, Some(v4));
        cache.set_fake_ip(v6, host).await;
        // Wait for the production cache writer with store-selected disabled.
        tokio::task::yield_now().await;
        tokio::time::advance(std::time::Duration::from_secs(10)).await;
        tokio::time::resume();
        let reopened =
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                loop {
                    let reopened = open();
                    if reopened.fake_ip_for(host, true).await == Some(v6) {
                        break reopened;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await?;
        drop(cache);
        for ip in [v4, v6] {
            assert_eq!(reopened.fake_ip_for(host, ip.is_ipv6()).await, Some(ip));
            assert_eq!(reopened.fake_host_for(ip).await.as_deref(), Some(host));
        }
        reopened.set_fake_ip(v6, "other.example").await;
        assert_eq!(reopened.fake_ip_for(host, true).await, None);
        reopened.flush_fake_ip_family(true).await;
        assert_eq!(reopened.fake_host_for(v6).await, None);
        assert_eq!(reopened.fake_host_for(v4).await.as_deref(), Some(host));
        Ok(())
    }

    #[tokio::test]
    async fn smart_stats_are_kept_only_when_asked() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("cache.db");
        std::fs::write(&path, "smart_stats: {g: {penalty: {}, site_stats: {}}}")?;
        for smart_stats in [true, false] {
            let cache = ThreadSafeCacheFile::with_persistence(
                &path.to_string_lossy(),
                Persistence {
                    selected: false,
                    fake_ip: false,
                    smart_stats,
                },
            );
            assert_eq!(cache.get_smart_stats("g").await.is_some(), smart_stats);
            cache.set_smart_stats("new", Default::default()).await;
            assert_eq!(cache.store.read().await.dirty, smart_stats);
        }
        Ok(())
    }

    #[tokio::test]
    async fn flush_keeps_what_another_profile_saved() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("cache.db");
        let path = path.to_string_lossy();
        let open = |smart_stats: bool| {
            ThreadSafeCacheFile::with_persistence(
                &path,
                Persistence {
                    selected: !smart_stats,
                    fake_ip: !smart_stats,
                    smart_stats,
                },
            )
        };
        let (old, new) = (open(false), open(true));
        old.set_selected("group", "server").await;
        old.set_fake_ip("198.18.0.5".parse()?, "host").await;
        old.flush().await;
        new.set_smart_stats("group", Default::default()).await;
        new.flush().await;

        let saved = open(false);
        assert_eq!(saved.get_selected("group").await.as_deref(), Some("server"));
        assert!(saved.fake_ip_for("host", false).await.is_some());
        assert!(open(true).get_smart_stats("group").await.is_some());
        Ok(())
    }
}
