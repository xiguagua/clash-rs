use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use tracing::{error, trace, warn};

const CACHE_FLUSH_COALESCE_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Serialize, Deserialize, Debug, Clone)]
struct Db {
    #[serde(default)]
    selected: HashMap<String, String>,
    #[serde(default)]
    ip_to_host: HashMap<String, String>,
    #[serde(default)]
    host_to_ip: HashMap<String, String>,
    #[serde(default)]
    smart_stats: HashMap<String, crate::proxy::group::smart::state::SmartStateData>,
    #[serde(default)]
    smart_policy_priority: HashMap<String, String>,
}

#[derive(Clone)]
pub struct ThreadSafeCacheFile {
    store: Arc<tokio::sync::RwLock<CacheFile>>,
    path: Arc<String>,
    dirty: Arc<AtomicBool>,
    dirty_notify: Arc<Notify>,
    flush_lock: Arc<tokio::sync::Mutex<()>>,
    writer_handle: Arc<tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>>,
    cancel_token: CancellationToken,
}

impl ThreadSafeCacheFile {
    pub fn new(path: &str, store_selected: bool) -> Self {
        Self::new_with_flush_interval(
            path,
            store_selected,
            CACHE_FLUSH_COALESCE_INTERVAL,
        )
    }

    fn new_with_flush_interval(
        path: &str,
        store_selected: bool,
        flush_interval: Duration,
    ) -> Self {
        let store = Arc::new(tokio::sync::RwLock::new(CacheFile::new(
            path,
            store_selected,
        )));

        let path = Arc::new(path.to_string());
        let dirty = Arc::new(AtomicBool::new(false));
        let dirty_notify = Arc::new(Notify::new());
        let flush_lock = Arc::new(tokio::sync::Mutex::new(()));
        let cancel_token = CancellationToken::new();

        let handle = if store_selected {
            let store_clone = store.clone();
            let path_clone = path.clone();
            let dirty_clone = dirty.clone();
            let dirty_notify_clone = dirty_notify.clone();
            let flush_lock_clone = flush_lock.clone();
            let cancel_clone = cancel_token.clone();

            Some(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel_clone.cancelled() => {
                            Self::flush_if_dirty_inner(
                                &store_clone,
                                &path_clone,
                                &dirty_clone,
                                &flush_lock_clone,
                            )
                            .await;
                            break;
                        }
                        _ = dirty_notify_clone.notified() => {
                            // Coalesce burst mutations into a single flash write
                            // while sleeping completely idle when nothing changes.
                            tokio::select! {
                                _ = cancel_clone.cancelled() => {
                                    Self::flush_if_dirty_inner(
                                        &store_clone,
                                        &path_clone,
                                        &dirty_clone,
                                        &flush_lock_clone,
                                    )
                                    .await;
                                    break;
                                }
                                _ = tokio::time::sleep(flush_interval) => {}
                            }
                            Self::flush_if_dirty_inner(
                                &store_clone,
                                &path_clone,
                                &dirty_clone,
                                &flush_lock_clone,
                            )
                            .await;
                        }
                    }
                }
            }))
        } else {
            None
        };

        Self {
            store,
            path,
            dirty,
            dirty_notify,
            flush_lock,
            writer_handle: Arc::new(tokio::sync::Mutex::new(handle)),
            cancel_token,
        }
    }

    fn mark_dirty(&self) {
        if !self.dirty.swap(true, Ordering::AcqRel) {
            self.dirty_notify.notify_one();
        }
    }

    async fn flush_if_dirty_inner(
        store: &tokio::sync::RwLock<CacheFile>,
        path: &str,
        dirty: &AtomicBool,
        flush_lock: &tokio::sync::Mutex<()>,
    ) {
        let _guard = flush_lock.lock().await;
        if !dirty.swap(false, Ordering::AcqRel) {
            return;
        }

        let db = {
            let r = store.read().await;
            if !r.store_selected() {
                return;
            }
            r.db.clone()
        };

        let s = match serde_yaml::to_string(&db) {
            Ok(s) => s,
            Err(e) => {
                error!("failed to serialize cache file: {}", e);
                return;
            }
        };

        let tmp_path = format!("{path}.tmp");
        let write_res = match tokio::fs::write(&tmp_path, &s).await {
            Ok(()) => match tokio::fs::rename(&tmp_path, path).await {
                Ok(()) => Ok(()),
                Err(_) => {
                    let _ = tokio::fs::remove_file(&tmp_path).await;
                    tokio::fs::write(path, s).await
                }
            },
            Err(_) => tokio::fs::write(path, s).await,
        };

        match write_res {
            Err(e) => {
                error!("failed to write cache file: {}", e);
            }
            _ => {
                trace!("cache file flushed to {}", path);
            }
        }
    }

    /// Flush any pending dirty changes to disk immediately without stopping
    /// the background writer task (e.g. before config reload reads `cache.db`).
    pub async fn flush(&self) {
        Self::flush_if_dirty_inner(
            &self.store,
            &self.path,
            &self.dirty,
            &self.flush_lock,
        )
        .await;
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

    pub async fn set_selected(&self, group: &str, server: &str) {
        let mut g = self.store.write().await;
        if g.store_selected() && g.set_selected(group, server) {
            drop(g);
            self.mark_dirty();
        }
    }

    pub async fn get_selected(&self, group: &str) -> Option<String> {
        let g = self.store.read().await;
        if g.store_selected() {
            g.db.selected.get(group).cloned()
        } else {
            None
        }
    }

    #[allow(dead_code)]
    pub async fn get_selected_map(&self) -> HashMap<String, String> {
        let g = self.store.read().await;
        if g.store_selected() {
            g.get_selected_map()
        } else {
            HashMap::new()
        }
    }

    pub async fn set_ip_to_host(&self, ip: &str, host: &str) {
        let changed = self.store.write().await.set_ip_to_host(ip, host);
        if changed {
            self.mark_dirty();
        }
    }

    pub async fn set_host_to_ip(&self, host: &str, ip: &str) {
        let changed = self.store.write().await.set_host_to_ip(host, ip);
        if changed {
            self.mark_dirty();
        }
    }

    pub async fn get_fake_ip(&self, ip_or_host: &str) -> Option<String> {
        self.store.read().await.get_fake_ip(ip_or_host)
    }

    pub async fn delete_fake_ip_pair(&self, ip: &str, host: &str) {
        let changed = self.store.write().await.delete_fake_ip_pair(ip, host);
        if changed {
            self.mark_dirty();
        }
    }

    pub async fn flush_fake_ip(&self) {
        let changed = self.store.write().await.flush_fake_ip();
        if changed {
            self.mark_dirty();
        }
    }

    /// Store smart proxy group statistics
    pub async fn set_smart_stats(
        &self,
        group_name: &str,
        stats: crate::proxy::group::smart::state::SmartStateData,
    ) {
        let (persist, changed) = {
            let mut g = self.store.write().await;
            let persist = g.store_selected();
            let changed = g.set_smart_stats(group_name, stats);
            (persist, changed)
        };
        if persist && changed {
            self.mark_dirty();
        }
    }

    /// Get smart proxy group statistics
    pub async fn get_smart_stats(
        &self,
        group_name: &str,
    ) -> Option<crate::proxy::group::smart::state::SmartStateData> {
        let g = self.store.read().await;
        g.get_smart_stats(group_name)
    }
}

struct CacheFile {
    db: Db,

    store_selected: bool,
}

impl CacheFile {
    pub fn new(path: &str, store_selected: bool) -> Self {
        let db = match std::fs::read_to_string(path) {
            Ok(s) => match serde_yaml::from_str(&s) {
                Ok(db) => db,
                Err(e) => {
                    error!(
                        "failed to parse cache file: {}, initializing a new one",
                        e
                    );
                    Db {
                        selected: HashMap::new(),
                        ip_to_host: HashMap::new(),
                        host_to_ip: HashMap::new(),
                        smart_stats: HashMap::new(),
                        smart_policy_priority: HashMap::new(),
                    }
                }
            },
            Err(e) => {
                warn!("failed to read cache file: {}, initializing a new one", e);
                Db {
                    selected: HashMap::new(),
                    ip_to_host: HashMap::new(),
                    host_to_ip: HashMap::new(),
                    smart_stats: HashMap::new(),
                    smart_policy_priority: HashMap::new(),
                }
            }
        };

        Self { db, store_selected }
    }

    pub fn store_selected(&self) -> bool {
        self.store_selected
    }

    pub fn set_selected(&mut self, group: &str, server: &str) -> bool {
        if self.db.selected.get(group).map(String::as_str) == Some(server) {
            return false;
        }
        self.db
            .selected
            .insert(group.to_string(), server.to_string());
        true
    }

    pub fn get_selected_map(&self) -> HashMap<String, String> {
        self.db.selected.clone()
    }

    pub fn set_ip_to_host(&mut self, ip: &str, host: &str) -> bool {
        if self.db.ip_to_host.get(ip).map(String::as_str) == Some(host) {
            return false;
        }
        self.db.ip_to_host.insert(ip.to_string(), host.to_string());
        true
    }

    pub fn set_host_to_ip(&mut self, host: &str, ip: &str) -> bool {
        if self.db.host_to_ip.get(host).map(String::as_str) == Some(ip) {
            return false;
        }
        self.db.host_to_ip.insert(host.to_string(), ip.to_string());
        true
    }

    pub fn get_fake_ip(&self, ip_or_host: &str) -> Option<String> {
        self.db
            .ip_to_host
            .get(ip_or_host)
            .or_else(|| self.db.host_to_ip.get(ip_or_host))
            .cloned()
    }

    pub fn delete_fake_ip_pair(&mut self, ip: &str, host: &str) -> bool {
        let removed_ip = self.db.ip_to_host.remove(ip).is_some();
        let removed_host = self.db.host_to_ip.remove(host).is_some();
        removed_ip || removed_host
    }

    pub fn flush_fake_ip(&mut self) -> bool {
        if self.db.ip_to_host.is_empty() && self.db.host_to_ip.is_empty() {
            return false;
        }
        self.db.ip_to_host.clear();
        self.db.host_to_ip.clear();
        true
    }

    pub fn set_smart_stats(
        &mut self,
        group_name: &str,
        stats: crate::proxy::group::smart::state::SmartStateData,
    ) -> bool {
        match self.db.smart_stats.get(group_name) {
            Some(existing) if existing == &stats => false,
            None if stats.penalty.is_empty() && stats.site_stats.is_empty() => {
                false
            }
            _ => {
                self.db.smart_stats.insert(group_name.to_string(), stats);
                true
            }
        }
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

    #[tokio::test]
    async fn does_not_write_when_clean() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.db");
        let path_str = path.to_str().unwrap();

        let cache = ThreadSafeCacheFile::new_with_flush_interval(
            path_str,
            true,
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
    }

    #[tokio::test]
    async fn writes_once_when_dirty_and_skips_redundant_writes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.db");
        let path_str = path.to_str().unwrap();

        let cache = ThreadSafeCacheFile::new_with_flush_interval(
            path_str,
            true,
            Duration::from_millis(30),
        );

        cache.set_selected("PROXY", "node-a").await;
        tokio::time::sleep(Duration::from_millis(80)).await;

        assert!(path.exists(), "dirty cache should be flushed to disk");
        let mtime1 = std::fs::metadata(&path).unwrap().modified().unwrap();

        // Setting the exact same value should not mark dirty or rewrite disk.
        tokio::time::sleep(Duration::from_millis(30)).await;
        cache.set_selected("PROXY", "node-a").await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        let mtime2 = std::fs::metadata(&path).unwrap().modified().unwrap();
        assert_eq!(
            mtime1, mtime2,
            "unchanged selection must not trigger redundant write"
        );

        // Changing the value and calling stop() flushes immediately without
        // waiting for the coalesce interval.
        cache.set_selected("PROXY", "node-b").await;
        cache.stop().await;

        let reloaded = CacheFile::new(path_str, true);
        assert_eq!(
            reloaded.db.selected.get("PROXY").map(String::as_str),
            Some("node-b")
        );
    }

    #[tokio::test]
    async fn set_smart_stats_skips_write_when_empty_or_unchanged() {
        use crate::proxy::group::smart::state::SmartStateData;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.db");
        let path_str = path.to_str().unwrap();

        let cache = ThreadSafeCacheFile::new_with_flush_interval(
            path_str,
            true,
            Duration::from_millis(20),
        );

        // Storing empty default stats when no prior entry exists must not write.
        cache
            .set_smart_stats("smart-group", SmartStateData::default())
            .await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(
            !path.exists(),
            "unchanged/empty smart_stats must not trigger a disk write"
        );

        // Storing non-empty stats should write once.
        let mut stats = SmartStateData::default();
        stats
            .penalty
            .insert("node-a".to_string(), Default::default());
        cache.set_smart_stats("smart-group", stats.clone()).await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(path.exists(), "changed smart_stats should flush to disk");
        let mtime1 = std::fs::metadata(&path).unwrap().modified().unwrap();

        // Storing identical stats again must not trigger another disk write.
        tokio::time::sleep(Duration::from_millis(30)).await;
        cache.set_smart_stats("smart-group", stats).await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        let mtime2 = std::fs::metadata(&path).unwrap().modified().unwrap();
        assert_eq!(
            mtime1, mtime2,
            "identical smart_stats must not rewrite cache.db"
        );

        cache.stop().await;
    }

    #[tokio::test]
    async fn stop_serializes_with_inflight_background_flush() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.db");
        let path_str = path.to_str().unwrap();

        // Repeatedly trigger background flush right as stop() runs so any
        // concurrent write / premature stop() return shows up as stale or
        // unparseable cache.db.
        for i in 0..20 {
            let cache = ThreadSafeCacheFile::new_with_flush_interval(
                path_str,
                true,
                Duration::from_millis(1),
            );
            let expected = format!("node-{i}");
            cache.set_selected("PROXY", &format!("old-{i}")).await;
            tokio::time::sleep(Duration::from_millis(1)).await;
            cache.set_selected("PROXY", &expected).await;
            cache.stop().await;

            let raw = std::fs::read_to_string(&path)
                .expect("cache.db must exist immediately after stop()");
            let parsed: Db = serde_yaml::from_str(&raw)
                .expect("cache.db must contain valid YAML after stop()");
            assert_eq!(
                parsed.selected.get("PROXY").map(String::as_str),
                Some(expected.as_str()),
                "iteration {i}: stop() must persist latest value without race"
            );
        }
    }

    #[tokio::test]
    async fn flush_persists_before_reload_and_keeps_writer_alive() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.db");
        let path_str = path.to_str().unwrap();

        let cache = ThreadSafeCacheFile::new_with_flush_interval(
            path_str,
            true,
            Duration::from_secs(60),
        );

        // First change flushed explicitly (simulating pre-reload flush)
        cache.set_selected("PROXY", "node-before-reload").await;
        cache.flush().await;

        let reloaded = CacheFile::new(path_str, true);
        assert_eq!(
            reloaded.db.selected.get("PROXY").map(String::as_str),
            Some("node-before-reload")
        );

        // Background writer remains alive if reload fails; stop() still works.
        cache.set_selected("PROXY", "node-after-failed-reload").await;
        cache.stop().await;

        let reloaded2 = CacheFile::new(path_str, true);
        assert_eq!(
            reloaded2.db.selected.get("PROXY").map(String::as_str),
            Some("node-after-failed-reload")
        );
    }
}
