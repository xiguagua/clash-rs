#[cfg_attr(target_os = "ios", allow(unused_imports))]
use std::{
    fs::{self, metadata},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime},
};

use chrono::{DateTime, Utc};
use futures::future::BoxFuture;
use tokio::sync::{Mutex, RwLock};
use tokio_util::sync::CancellationToken;
use tracing::{info, trace, warn};

use crate::common::utils;

use super::{ProviderVehicleType, ThreadSafeProviderVehicle};

/// Delay before retrying a failed first load or file watch, doubled each time.
const RETRY_MIN: Duration = Duration::from_secs(5);
const RETRY_MAX: Duration = Duration::from_secs(300);

/// Longest a download may take, since it keeps startup or other updates
/// waiting.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);

struct Inner {
    updated_at: SystemTime,
    /// Of the installed content. `None` while other content replaces it, so
    /// that an update dropped meanwhile, e.g. because an API client
    /// disconnects, is followed by a full one.
    hash: Option<[u8; 16]>,
    /// The content loaded by `initial()` came from a cache older than the
    /// interval, so polling should refresh right away.
    stale: bool,
    /// Content has been loaded at least once.
    loaded: bool,
}

struct State {
    inner: RwLock<Inner>,
    /// Serializes updates, including installing their content, without
    /// blocking readers during a download.
    updating: Mutex<()>,
}

pub struct Fetcher<U, P> {
    name: String,
    interval: Duration,
    vehicle: ThreadSafeProviderVehicle,
    ticker_interval: Duration,
    state: Arc<State>,
    parser: Arc<P>,
    pub on_update: Option<Arc<U>>,
    /// Aborts the polling and file-watch tasks on drop so config reloads don't
    /// leak tasks or OS watches.
    cancel_token: CancellationToken,
}

impl<U, P> Drop for Fetcher<U, P> {
    fn drop(&mut self) {
        self.cancel_token.cancel();
    }
}

/// Reads the vehicle, giving up once the fetcher is stopped.
async fn read_vehicle(
    vehicle: &ThreadSafeProviderVehicle,
    cancel_token: &CancellationToken,
) -> anyhow::Result<Vec<u8>> {
    tokio::select! {
        biased;
        _ = cancel_token.cancelled() => anyhow::bail!("provider stopped"),
        content = tokio::time::timeout(DOWNLOAD_TIMEOUT, vehicle.read()) => {
            Ok(content.map_err(|_| anyhow::anyhow!("download timed out"))??)
        }
    }
}

/// Sends to `tx` when `file` changes, for as long as the watcher lives.
///
/// Watches the parent directory (not the file itself) so atomic-save editors
/// that replace the inode (vim, VS Code, `sed -i`) keep working, filtering
/// events down to the file name.
#[cfg(not(target_os = "ios"))]
fn watch_file(
    file: &Path,
    tx: tokio::sync::mpsc::Sender<()>,
) -> notify::Result<notify::RecommendedWatcher> {
    use notify::{EventKind, RecursiveMode, Watcher, recommended_watcher};

    let dir = file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = file.file_name().map(ToOwned::to_owned);
    let mut watcher =
        recommended_watcher(move |result: notify::Result<notify::Event>| {
            let Ok(event) = result else { return };
            // Accept any non-access event: macOS/Windows backends report
            // ordinary writes as `Modify(Any)`/`Modify(Metadata)`, so a
            // narrow filter would miss them. Over-triggering is harmless: a
            // same-hash reload is a no-op and no longer touches the mtime.
            if matches!(event.kind, EventKind::Access(_)) {
                return;
            }
            // Filter to our file, but accept directory-scoped events that
            // carry no path rather than miss a change.
            if let Some(want) = &name
                && !event.paths.is_empty()
                && !event.paths.iter().any(|p| p.file_name() == Some(want))
            {
                return;
            }
            let _ = tx.try_send(());
        })?;
    watcher.watch(dir, RecursiveMode::NonRecursive)?;
    Ok(watcher)
}

/// Atomically replaces an http provider's cache file off the async runtime.
/// A stopped fetcher must not write: its successor may use the same file.
async fn save_cache(
    path: String,
    content: Vec<u8>,
    cancel_token: &CancellationToken,
) -> std::io::Result<()> {
    // One at a time, so that a write which began before the stop ends before
    // the successor's.
    static SAVING: Mutex<()> = Mutex::const_new(());
    let cancel_token = cancel_token.clone();
    tokio::task::spawn_blocking(move || {
        let _saving = SAVING.blocking_lock();
        if cancel_token.is_cancelled() {
            return Err(std::io::Error::other("provider stopped"));
        }
        let path = Path::new(&path);
        if let Some(prefix) = path.parent()
            && !prefix.as_os_str().is_empty()
        {
            fs::create_dir_all(prefix)?;
        }
        utils::write_atomic(path, &content)
    })
    .await?
}

impl<T, U, P> Fetcher<U, P>
where
    T: Send + Sync + 'static,
    U: Fn(T) -> BoxFuture<'static, ()> + Send + Sync + 'static,
    P: Fn(&[u8]) -> anyhow::Result<T> + Send + Sync + 'static,
{
    pub fn new(
        name: String,
        interval: Duration,
        vehicle: ThreadSafeProviderVehicle,
        parser: P,
        on_update: Option<U>,
    ) -> Self {
        Self {
            name,
            interval,
            vehicle,
            ticker_interval: interval,
            state: Arc::new(State {
                inner: RwLock::new(Inner {
                    updated_at: SystemTime::UNIX_EPOCH,
                    hash: None,
                    stale: false,
                    loaded: false,
                }),
                updating: Mutex::new(()),
            }),
            parser: Arc::new(parser),
            on_update: on_update.map(|f| Arc::new(f)),
            cancel_token: CancellationToken::new(),
        }
    }

    /// Also stop the polling and file-watch tasks when `parent` is
    /// cancelled, even if this fetcher is still referenced.
    pub fn with_cancel_token(mut self, parent: &CancellationToken) -> Self {
        self.cancel_token = parent.child_token();
        self
    }

    /// Stop polling, watching and any update under way, even if this fetcher
    /// is still referenced.
    pub fn stop(&self) {
        self.cancel_token.cancel();
    }

    pub fn name(&self) -> &str {
        self.name.as_str()
    }

    pub fn vehicle_type(&self) -> ProviderVehicleType {
        self.vehicle.typ()
    }

    pub async fn updated_at(&self) -> DateTime<Utc> {
        self.state.inner.read().await.updated_at.into()
    }

    /// Load the content, install it with `on_update`, then keep it up to date:
    /// refresh it periodically and watch a local file.
    ///
    /// A failed first load is returned, and retried in the background.
    pub async fn start(&self) -> anyhow::Result<()> {
        let loaded = {
            // Held until the content is installed, see `update_inner`.
            let _updating = self.state.updating.lock().await;
            match self.initial().await {
                Ok(items) => {
                    if let Some(on_update) = &self.on_update {
                        on_update(items).await;
                    }
                    Ok(())
                }
                Err(e) => Err(e),
            }
        };
        self.start_polling().await;
        self.start_watch();
        loaded
    }

    /// Reads the cache or local file, or downloads it.
    pub(super) async fn initial(&self) -> anyhow::Result<T> {
        let mut is_local = false;
        let mut immediately_update = false;

        let vehicle_path = self.vehicle.path().to_owned();

        let mut updated_at = SystemTime::now();

        // Whether `content` came from the network rather than the cache.
        let mut downloaded = false;
        let mut content = match metadata(&vehicle_path) {
            Ok(meta) => {
                let content = fs::read(&vehicle_path)?;
                is_local = true;
                // Clamp future mtimes: `updated_at()` converts to chrono,
                // which panics on far-future times (possible on tmpfs).
                updated_at = meta.modified()?.min(updated_at);
                // A cache file dated in the future (no RTC before NTP sync,
                // or a file copied from another machine) makes
                // `duration_since` fail. Treat it as fresh: the regular
                // update interval refreshes it, and we avoid racing an
                // immediate refresh against the caller installing the cache.
                immediately_update = SystemTime::now()
                    .duration_since(updated_at)
                    .is_ok_and(|age| age > self.interval);
                content
            }
            Err(_) => {
                downloaded = true;
                read_vehicle(&self.vehicle, &self.cancel_token).await?
            }
        };

        let parser_guard = &self.parser;

        let items = match (parser_guard)(&content) {
            Ok(proxies) => proxies,
            Err(e) => {
                if !is_local {
                    return Err(e);
                }
                // The cache is unreadable: replace it with a fresh copy.
                content = read_vehicle(&self.vehicle, &self.cancel_token).await?;
                downloaded = true;
                (parser_guard)(&content)?
            }
        };

        let hash = utils::md5(&content)[..16]
            .try_into()
            .expect("md5 must be 16 bytes");

        if downloaded {
            // Fresh content: record when we got it and skip the immediate
            // refresh meant for a stale cache.
            updated_at = SystemTime::now();
            immediately_update = false;
            if self.vehicle_type() != ProviderVehicleType::File {
                save_cache(
                    self.vehicle.path().to_owned(),
                    content,
                    &self.cancel_token,
                )
                .await?;
            }
        }

        // Commit only once the cache write succeeded.
        let mut inner = self.state.inner.write().await;
        inner.updated_at = updated_at;
        inner.hash = Some(hash);
        inner.stale = immediately_update;
        inner.loaded = true;

        Ok(items)
    }

    /// Start periodic refreshes. Call after installing the items returned by
    /// [`Fetcher::initial`]: when the cache was stale the first refresh runs
    /// right away, and its `on_update` must not be overwritten by the older
    /// initial items.
    ///
    /// If `initial` failed, the load is first retried with a backoff.
    async fn start_polling(&self) {
        let (stale, loaded) = {
            let inner = self.state.inner.read().await;
            (inner.stale, inner.loaded)
        };
        if loaded && self.ticker_interval.is_zero() {
            return;
        }
        // The first tick is one interval out: `initial` just loaded the
        // content, and a stale cache is refreshed by `pull_loop` directly.
        let ticker = (!self.ticker_interval.is_zero()).then(|| {
            tokio::time::interval_at(
                tokio::time::Instant::now() + self.ticker_interval,
                self.ticker_interval,
            )
        });
        self.pull_loop(stale, !loaded, ticker).await;
    }

    /// Fetch the content and install it with `on_update` if it changed.
    /// Returns whether it changed.
    pub async fn update(&self) -> anyhow::Result<bool> {
        Fetcher::<U, P>::update_inner(
            self.state.clone(),
            self.vehicle.clone(),
            self.parser.clone(),
            self.on_update.clone(),
            &self.cancel_token,
        )
        .await
    }

    async fn update_inner(
        state: Arc<State>,
        vehicle: ThreadSafeProviderVehicle,
        parser: Arc<P>,
        on_update: Option<Arc<U>>,
        cancel_token: &CancellationToken,
    ) -> anyhow::Result<bool> {
        // Held until the content is installed, so that an older update can't
        // overwrite a newer one.
        let _updating = state.updating.lock().await;
        let content = read_vehicle(&vehicle, cancel_token).await?;
        let proxies = parser(&content)?;

        let now = SystemTime::now();
        let hash = utils::md5(&content)[..16]
            .try_into()
            .expect("md5 must be 16 bytes");

        let mut this = state.inner.write().await;
        if this.hash == Some(hash) {
            this.updated_at = now;
            // Only bump the mtime of an http cache file (for the staleness
            // check). Doing it to a watched `File` vehicle would re-trigger the
            // watcher in an endless read→touch→event loop.
            if vehicle.typ() != ProviderVehicleType::File {
                let path = vehicle.path().to_owned();
                tokio::task::spawn_blocking(move || {
                    fs::set_times(
                        path,
                        fs::FileTimes::new().set_accessed(now).set_modified(now),
                    )
                })
                .await??;
            }
            this.loaded = true;
            return Ok(false);
        }
        this.hash = None;
        drop(this);

        if vehicle.typ() != ProviderVehicleType::File {
            save_cache(vehicle.path().to_owned(), content, cancel_token).await?;
        }

        if let Some(on_update) = on_update {
            on_update(proxies).await;
        }

        let mut this = state.inner.write().await;
        this.hash = Some(hash);
        this.updated_at = now;
        this.loaded = true;
        Ok(true)
    }

    /// Run one update cycle, invoking `on_update` when the content changed.
    /// Shared by the polling loop and the file watcher so they can't diverge.
    /// Returns whether the content was read and parsed.
    async fn run_update(
        state: Arc<State>,
        vehicle: ThreadSafeProviderVehicle,
        parser: Arc<P>,
        on_update: Option<Arc<U>>,
        name: &str,
        cancel_token: &CancellationToken,
    ) -> bool {
        match Fetcher::<U, P>::update_inner(
            state,
            vehicle,
            parser,
            on_update,
            cancel_token,
        )
        .await
        {
            Ok(true) => info!("fetcher {} updated", name),
            Ok(false) => trace!("fetcher {} no update", name),
            Err(_) if cancel_token.is_cancelled() => return false,
            Err(e) => {
                warn!("{} update failed: {}", name, e);
                return false;
            }
        }
        true
    }

    /// Watch the provider's local file and reload its content on change.
    /// No-op for non-`File` vehicles.
    ///
    /// On iOS (especially inside NetworkExtension), local provider files are
    /// managed inside the app sandbox rather than live-edited externally, so
    /// this is a no-op there to avoid an extra kqueue thread and directory FDs.
    #[cfg(target_os = "ios")]
    fn start_watch(&self) {}

    /// Watch the provider's local file and reload its content on change.
    /// No-op for non-`File` vehicles.
    ///
    /// A watch that can't be set up, e.g. because the directory doesn't exist
    /// yet, is retried in the background.
    #[cfg(not(target_os = "ios"))]
    fn start_watch(&self) {
        if self.vehicle_type() != ProviderVehicleType::File {
            return;
        }

        let file_path = PathBuf::from(self.vehicle.path());
        let state = self.state.clone();
        let vehicle = self.vehicle.clone();
        let parser = self.parser.clone();
        let on_update = self.on_update.clone();
        let name = self.name.clone();
        let cancel_token = self.cancel_token.clone();

        let (tx, mut rx) = tokio::sync::mpsc::channel::<()>(1);
        let mut watcher = watch_file(&file_path, tx.clone());
        if let Err(e) = &watcher {
            warn!("provider '{name}': can't watch its file, will retry: {e}");
        }

        tokio::spawn(async move {
            let mut delay = RETRY_MIN;
            // Kept alive in the task so events keep flowing.
            let _watcher = loop {
                match watcher {
                    Ok(watcher) => {
                        // The file may have changed before it was watched.
                        let _ = tx.try_send(());
                        break watcher;
                    }
                    Err(_) => {
                        tokio::select! {
                            _ = cancel_token.cancelled() => return,
                            _ = tokio::time::sleep(delay) => {}
                        }
                        delay = (delay * 2).min(RETRY_MAX);
                        watcher = watch_file(&file_path, tx.clone());
                    }
                }
            };

            loop {
                tokio::select! {
                    _ = cancel_token.cancelled() => break,
                    _ = rx.recv() => {
                        // Debounce a burst of writes into a single reload.
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        while rx.try_recv().is_ok() {}

                        Fetcher::<U, P>::run_update(
                            state.clone(),
                            vehicle.clone(),
                            parser.clone(),
                            on_update.clone(),
                            &name,
                            &cancel_token,
                        )
                        .await;
                    }
                }
            }
        });
    }

    async fn pull_loop(
        &self,
        immediately_update: bool,
        retry_first_load: bool,
        mut ticker: Option<tokio::time::Interval>,
    ) {
        let state = self.state.clone();
        let vehicle = self.vehicle.clone();
        let parser = self.parser.clone();
        let on_update = self.on_update.clone();
        let name = self.name.clone();
        let cancel_token = self.cancel_token.clone();
        let fire_immediately = immediately_update;
        let max_retry_delay = if self.ticker_interval.is_zero() {
            RETRY_MAX
        } else {
            self.ticker_interval.min(RETRY_MAX)
        };

        tokio::spawn(async move {
            let run = |()| {
                Fetcher::<U, P>::run_update(
                    state.clone(),
                    vehicle.clone(),
                    parser.clone(),
                    on_update.clone(),
                    &name,
                    &cancel_token,
                )
            };

            if retry_first_load {
                let mut delay = RETRY_MIN.min(max_retry_delay);
                loop {
                    tokio::select! {
                        _ = cancel_token.cancelled() => return,
                        _ = tokio::time::sleep(delay) => {}
                    }
                    // A manual update or the watcher may have loaded it.
                    if state.inner.read().await.loaded || run(()).await {
                        break;
                    }
                    delay = (delay * 2).min(max_retry_delay);
                }
                if let Some(ticker) = ticker.as_mut() {
                    ticker.reset();
                }
            } else if fire_immediately {
                run(()).await;
            }
            let Some(mut ticker) = ticker else { return };
            loop {
                tokio::select! {
                    _ = cancel_token.cancelled() => break,
                    _ = ticker.tick() => {
                        run(()).await;
                    }
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::{path::Path, sync::Arc, time::Duration};

    use futures::future::BoxFuture;
    use tokio::time::sleep;

    use crate::app::remote_content_manager::providers::{
        MockProviderVehicle, ProviderVehicle, ProviderVehicleType,
    };

    use super::{DOWNLOAD_TIMEOUT, Fetcher};

    #[tokio::test]
    async fn test_fetcher() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(32);
        let tx1 = tx.clone();

        let mut mock_vehicle = MockProviderVehicle::new();
        let mock_file = std::env::temp_dir().join(format!(
            "{}-{}",
            "mock_provider_vehicle",
            uuid::Uuid::new_v4()
        ));
        if Path::new(mock_file.to_str().unwrap()).exists() {
            std::fs::remove_file(&mock_file).unwrap();
        }
        std::fs::write(&mock_file, vec![1, 2, 3]).unwrap();

        mock_vehicle
            .expect_path()
            .return_const(mock_file.to_str().unwrap().to_owned());
        mock_vehicle.expect_read().returning(|| Ok(vec![4, 5, 6]));
        mock_vehicle
            .expect_typ()
            .return_const(ProviderVehicleType::File);

        let parser = move |i: &[u8]| -> anyhow::Result<String> {
            let copy = i.to_owned();
            tx1.try_send(copy).unwrap();
            Ok("parsed".to_owned())
        };

        let updater = move |input: String| -> BoxFuture<'static, ()> {
            Box::pin(async move {
                assert_eq!(input, "parsed".to_owned());
            })
        };

        let f = Fetcher::new(
            "test_fetcher".to_string(),
            Duration::from_secs(1),
            Arc::new(mock_vehicle),
            parser,
            Some(updater),
        );

        let _ = f.initial().await;
        f.start_polling().await;

        sleep(Duration::from_secs_f64(5.5)).await;
        f.stop();

        drop(tx);
        drop(f);

        let mut parsed = vec![];

        while let Some(message) = rx.recv().await {
            parsed.push(message);
        }

        assert!(parsed.len() > 5);
        assert_eq!(parsed[0], vec![1, 2, 3]);
        assert_eq!(parsed[1], vec![4, 5, 6]);
    }

    fn http_vehicle(path: &Path, body: &'static [u8]) -> MockProviderVehicle {
        let mut vehicle = MockProviderVehicle::new();
        vehicle
            .expect_path()
            .return_const(path.to_str().unwrap().to_owned());
        vehicle.expect_read().returning(move || Ok(body.to_vec()));
        vehicle.expect_typ().return_const(ProviderVehicleType::Http);
        vehicle
    }

    /// A download at startup (no cache, or a cache that fails to parse) is
    /// saved to the cache and timestamped now, not left at the epoch or at
    /// the bad file's age until the first poll.
    #[tokio::test]
    async fn initial_download_is_timestamped_and_cached() {
        let parser = |i: &[u8]| -> anyhow::Result<String> {
            anyhow::ensure!(i != b"bad", "bad cache");
            Ok(String::from_utf8_lossy(i).into_owned())
        };
        let recent = chrono::Utc::now() - chrono::Duration::seconds(60);

        // No cache yet.
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("sub").join("cache.yaml");
        let f = Fetcher::<_, _>::new(
            "fresh".to_string(),
            Duration::from_secs(60),
            Arc::new(http_vehicle(&cache, b"good")),
            parser,
            None::<fn(String) -> BoxFuture<'static, ()>>,
        );
        assert_eq!(f.initial().await.unwrap(), "good");
        assert_eq!(std::fs::read(&cache).unwrap(), b"good");
        assert!(f.updated_at().await > recent);

        // An old cache that no longer parses.
        std::fs::write(&cache, "bad").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&cache)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(3600))
            .unwrap();
        let f = Fetcher::<_, _>::new(
            "recovered".to_string(),
            Duration::from_secs(60),
            Arc::new(http_vehicle(&cache, b"good")),
            parser,
            None::<fn(String) -> BoxFuture<'static, ()>>,
        );
        assert_eq!(f.initial().await.unwrap(), "good");
        assert_eq!(std::fs::read(&cache).unwrap(), b"good");
        assert!(f.updated_at().await > recent);
        assert!(!f.state.inner.read().await.stale);
    }

    /// With a stale cache, the immediate refresh must not run before the
    /// caller installs the cached items, or they would overwrite the fresh
    /// content.
    #[tokio::test]
    async fn stale_cache_refreshes_after_initial_items_are_installed() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache.yaml");
        std::fs::write(&cache, "old").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&cache)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(3600))
            .unwrap();

        let mut vehicle = MockProviderVehicle::new();
        vehicle
            .expect_path()
            .return_const(cache.to_str().unwrap().to_owned());
        vehicle.expect_read().returning(|| Ok(b"new".to_vec()));
        vehicle.expect_typ().return_const(ProviderVehicleType::Http);

        let installed = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let updater = {
            let installed = installed.clone();
            move |input: String| -> BoxFuture<'static, ()> {
                installed.lock().unwrap().push(input);
                Box::pin(async {})
            }
        };
        let parser = |i: &[u8]| -> anyhow::Result<String> {
            Ok(String::from_utf8_lossy(i).into_owned())
        };

        let f = Fetcher::new(
            "stale".to_string(),
            Duration::from_secs(60),
            Arc::new(vehicle),
            parser,
            Some(updater),
        );

        let items = f.initial().await.unwrap();
        assert_eq!(items, "old");
        sleep(Duration::from_millis(200)).await;
        assert!(
            installed.lock().unwrap().is_empty(),
            "refresh ran before the initial items were installed"
        );

        // What a provider's `initialize` does: install, then start polling.
        (f.on_update.as_ref().unwrap())(items).await;
        f.start_polling().await;
        for _ in 0..50 {
            if installed.lock().unwrap().len() == 2 {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(*installed.lock().unwrap(), ["old", "new"]);
    }

    /// Polling must not download again right after `initial`: once for a
    /// fresh cache would be wasted, and a stale cache already refreshes
    /// immediately.
    #[tokio::test]
    async fn first_poll_waits_one_interval() {
        for stale in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let cache = dir.path().join("cache.yaml");
            std::fs::write(&cache, "old").unwrap();
            if stale {
                std::fs::File::options()
                    .write(true)
                    .open(&cache)
                    .unwrap()
                    .set_modified(
                        std::time::SystemTime::now() - Duration::from_secs(3600),
                    )
                    .unwrap();
            }
            let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let mut vehicle = MockProviderVehicle::new();
            vehicle
                .expect_path()
                .return_const(cache.to_str().unwrap().to_owned());
            let r = reads.clone();
            vehicle.expect_read().returning(move || {
                r.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(b"new".to_vec())
            });
            vehicle.expect_typ().return_const(ProviderVehicleType::Http);
            let f = Fetcher::new(
                "poll".to_string(),
                Duration::from_secs(1),
                Arc::new(vehicle),
                |i: &[u8]| -> anyhow::Result<String> {
                    Ok(String::from_utf8_lossy(i).into_owned())
                },
                None::<fn(String) -> BoxFuture<'static, ()>>,
            );
            f.initial().await.unwrap();
            f.start_polling().await;
            sleep(Duration::from_millis(500)).await;
            assert_eq!(
                reads.load(std::sync::atomic::Ordering::SeqCst),
                usize::from(stale)
            );
            sleep(Duration::from_millis(1000)).await;
            assert_eq!(
                reads.load(std::sync::atomic::Ordering::SeqCst),
                usize::from(stale) + 1
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn failed_first_load_is_retried() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.yaml");
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut vehicle = MockProviderVehicle::new();
        vehicle
            .expect_path()
            .return_const(path.to_str().unwrap().to_owned());
        let r = reads.clone();
        vehicle.expect_read().returning(move || {
            if r.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < 3 {
                Err(std::io::Error::other("network is unreachable"))
            } else {
                Ok(b"rules".to_vec())
            }
        });
        // `File` skips the blocking cache write, which upsets the paused clock.
        vehicle.expect_typ().return_const(ProviderVehicleType::File);

        let installed = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let updater = {
            let installed = installed.clone();
            move |input: String| -> BoxFuture<'static, ()> {
                installed.lock().unwrap().push(input);
                Box::pin(async {})
            }
        };
        let f = Fetcher::new(
            "retry".to_string(),
            Duration::from_secs(3600),
            Arc::new(vehicle),
            |i: &[u8]| -> anyhow::Result<String> {
                Ok(String::from_utf8_lossy(i).into_owned())
            },
            Some(updater),
        );
        let reads = || reads.load(std::sync::atomic::Ordering::SeqCst);

        assert!(f.initial().await.is_err());
        f.start_polling().await;

        // Retries run at 5s, 15s and 35s; the last one succeeds.
        sleep(Duration::from_secs(34)).await;
        assert_eq!(reads(), 3);
        assert!(installed.lock().unwrap().is_empty());
        sleep(Duration::from_secs(2)).await;
        assert_eq!(reads(), 4);
        assert_eq!(*installed.lock().unwrap(), ["rules"]);

        // Regular polling counts from the successful load.
        sleep(Duration::from_secs(3598)).await;
        assert_eq!(reads(), 4);
        sleep(Duration::from_secs(2)).await;
        assert_eq!(reads(), 5);
    }

    #[tokio::test(start_paused = true)]
    async fn failed_first_load_is_retried_without_interval() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.yaml");
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut vehicle = MockProviderVehicle::new();
        vehicle
            .expect_path()
            .return_const(path.to_str().unwrap().to_owned());
        let r = reads.clone();
        vehicle.expect_read().returning(move || {
            if r.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < 1 {
                Err(std::io::Error::other("network is unreachable"))
            } else {
                Ok(b"rules".to_vec())
            }
        });
        vehicle.expect_typ().return_const(ProviderVehicleType::File);
        let f = Fetcher::new(
            "retry".to_string(),
            Duration::ZERO,
            Arc::new(vehicle),
            |i: &[u8]| -> anyhow::Result<String> {
                Ok(String::from_utf8_lossy(i).into_owned())
            },
            None::<fn(String) -> BoxFuture<'static, ()>>,
        );

        assert!(f.initial().await.is_err());
        f.start_polling().await;
        sleep(Duration::from_secs(6)).await;
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 2);
        sleep(Duration::from_secs(3600)).await;
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn manual_update_stops_first_load_retries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.yaml");
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut vehicle = MockProviderVehicle::new();
        vehicle
            .expect_path()
            .return_const(path.to_str().unwrap().to_owned());
        let r = reads.clone();
        vehicle.expect_read().returning(move || {
            // Only the manual update succeeds.
            match r.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                1 => Ok(b"rules".to_vec()),
                _ => Err(std::io::Error::other("network is unreachable")),
            }
        });
        vehicle.expect_typ().return_const(ProviderVehicleType::File);
        let f = Fetcher::new(
            "retry".to_string(),
            Duration::ZERO,
            Arc::new(vehicle),
            |i: &[u8]| -> anyhow::Result<String> {
                Ok(String::from_utf8_lossy(i).into_owned())
            },
            None::<fn(String) -> BoxFuture<'static, ()>>,
        );

        assert!(f.initial().await.is_err());
        f.start_polling().await;
        sleep(Duration::from_secs(2)).await;
        assert!(f.update().await.unwrap());
        sleep(Duration::from_secs(3600)).await;
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// Returns "v1", "v2", ... after `delay`.
    struct SlowVehicle {
        path: String,
        typ: ProviderVehicleType,
        delay: Duration,
        reads: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl ProviderVehicle for SlowVehicle {
        async fn read(&self) -> std::io::Result<Vec<u8>> {
            let n = self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            sleep(self.delay).await;
            Ok(format!("v{}", n + 1).into_bytes())
        }

        fn path(&self) -> &str {
            &self.path
        }

        fn typ(&self) -> ProviderVehicleType {
            self.typ
        }
    }

    fn slow_vehicle(
        path: &Path,
        typ: ProviderVehicleType,
        delay: Duration,
    ) -> Arc<SlowVehicle> {
        Arc::new(SlowVehicle {
            path: path.to_str().unwrap().to_owned(),
            typ,
            delay,
            reads: Default::default(),
        })
    }

    fn parse(i: &[u8]) -> anyhow::Result<String> {
        Ok(String::from_utf8_lossy(i).into_owned())
    }

    #[tokio::test(start_paused = true)]
    async fn concurrent_updates_install_in_order() {
        let installed = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let i = installed.clone();
        let f = Fetcher::new(
            "order".to_string(),
            Duration::ZERO,
            slow_vehicle(
                Path::new("unused"),
                ProviderVehicleType::File,
                Duration::from_millis(1),
            ),
            parse,
            Some(move |input: String| -> BoxFuture<'static, ()> {
                let installed = i.clone();
                Box::pin(async move {
                    if input == "v1" {
                        sleep(Duration::from_secs(1)).await;
                    }
                    installed.lock().unwrap().push(input);
                })
            }),
        );

        let (a, b) = tokio::join!(f.update(), f.update());
        assert!(a.unwrap() && b.unwrap());
        assert_eq!(*installed.lock().unwrap(), ["v1", "v2"]);
    }

    /// Whether the source still has the same content or is back at the old one.
    #[tokio::test(start_paused = true)]
    async fn dropped_update_is_followed_by_a_full_one() -> anyhow::Result<()> {
        for next in ["v2", "v1"] {
            let dir = tempfile::tempdir()?;
            let cache = dir.path().join("cache.yaml");
            let mut vehicle = MockProviderVehicle::new();
            vehicle
                .expect_path()
                .return_const(cache.to_string_lossy().into_owned());
            vehicle.expect_typ().return_const(ProviderVehicleType::Http);
            let mut contents = ["v1", "v2", next].into_iter();
            vehicle.expect_read().returning(move || {
                Ok(contents.next().unwrap_or_default().as_bytes().to_vec())
            });
            let (tx, mut installing) = tokio::sync::mpsc::unbounded_channel();
            let f = Fetcher::new(
                "dropped".to_string(),
                Duration::ZERO,
                Arc::new(vehicle),
                parse,
                Some(move |input: String| -> BoxFuture<'static, ()> {
                    let _ = tx.send(input);
                    Box::pin(sleep(Duration::from_secs(1)))
                }),
            );

            assert!(f.update().await?);
            assert_eq!(installing.recv().await.as_deref(), Some("v1"));
            tokio::select! {
                _ = f.update() => anyhow::bail!("not dropped"),
                content = installing.recv() => {
                    assert_eq!(content.as_deref(), Some("v2"));
                }
            }
            assert!(f.update().await?, "{next} not installed");
            assert_eq!(installing.recv().await.as_deref(), Some(next));
            assert_eq!(std::fs::read_to_string(&cache)?, next);
        }
        Ok(())
    }

    /// A fetcher replaced by a config reload must leave the cache file to its
    /// successor, even when stopped in the middle of a download.
    #[tokio::test]
    async fn stopped_fetcher_does_not_write_cache() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache.yaml");
        let f = Fetcher::new(
            "stopped".to_string(),
            Duration::ZERO,
            slow_vehicle(
                &cache,
                ProviderVehicleType::Http,
                Duration::from_millis(100),
            ),
            parse,
            None::<fn(String) -> BoxFuture<'static, ()>>,
        );

        let stop = async {
            sleep(Duration::from_millis(20)).await;
            f.stop();
        };
        let (updated, ()) = tokio::join!(f.update(), stop);
        assert!(updated.is_err());
        assert!(f.initial().await.is_err());
        assert!(!cache.exists());
    }

    #[tokio::test(start_paused = true)]
    async fn endless_download_times_out() {
        let f = Fetcher::new(
            "endless".to_string(),
            Duration::ZERO,
            slow_vehicle(
                Path::new("unused"),
                ProviderVehicleType::File,
                DOWNLOAD_TIMEOUT * 2,
            ),
            parse,
            None::<fn(String) -> BoxFuture<'static, ()>>,
        );
        let start = tokio::time::Instant::now();
        assert!(f.update().await.is_err());
        assert!(start.elapsed() < DOWNLOAD_TIMEOUT + Duration::from_secs(1));
    }

    /// An http cache is replaced atomically, leaving no temp file behind.
    #[tokio::test]
    async fn update_replaces_http_cache_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache.yaml");
        std::fs::write(&cache, "old").unwrap();
        let f = Fetcher::new(
            "atomic".to_string(),
            Duration::from_secs(60),
            Arc::new(http_vehicle(&cache, b"new")),
            |i: &[u8]| -> anyhow::Result<String> {
                Ok(String::from_utf8_lossy(i).into_owned())
            },
            None::<fn(String) -> BoxFuture<'static, ()>>,
        );
        assert_eq!(f.initial().await.unwrap(), "old");
        assert!(f.update().await.unwrap());
        assert_eq!(std::fs::read(&cache).unwrap(), b"new");
        assert!(!f.update().await.unwrap());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn updated_at_does_not_wait_for_a_download() {
        use crate::app::remote_content_manager::providers::ProviderVehicle;

        struct SlowVehicle(String, Arc<tokio::sync::Notify>);

        #[async_trait::async_trait]
        impl ProviderVehicle for SlowVehicle {
            async fn read(&self) -> std::io::Result<Vec<u8>> {
                self.1.notified().await;
                Ok(b"x".to_vec())
            }

            fn path(&self) -> &str {
                &self.0
            }

            fn typ(&self) -> ProviderVehicleType {
                ProviderVehicleType::Http
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.yaml").to_str().unwrap().to_owned();
        let release = Arc::new(tokio::sync::Notify::new());
        let f = Fetcher::new(
            "p".into(),
            Duration::ZERO,
            Arc::new(SlowVehicle(path, release.clone())),
            |_: &[u8]| Ok(()),
            None::<fn(()) -> BoxFuture<'static, ()>>,
        );

        let mut update = Box::pin(f.update());
        assert!(futures::poll!(&mut update).is_pending());
        tokio::time::timeout(Duration::from_secs(1), f.updated_at())
            .await
            .expect("updated_at blocked by the download");
        release.notify_one();
        update.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn file_is_watched_once_its_directory_exists() -> anyhow::Result<()> {
        use crate::app::remote_content_manager::providers::file_vehicle;

        let dir = tempfile::tempdir()?;
        let file = dir.path().join("later").join("list");
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let f = Fetcher::new(
            "late".to_owned(),
            Duration::ZERO,
            Arc::new(file_vehicle::Vehicle::new(&file.to_string_lossy())),
            |i: &[u8]| Ok(String::from_utf8(i.to_vec())?),
            Some(move |content: String| -> BoxFuture<'static, ()> {
                let _ = tx.send(content);
                Box::pin(async {})
            }),
        );
        assert!(f.start().await.is_err());

        std::fs::create_dir(dir.path().join("later"))?;
        std::fs::write(&file, "old")?;
        assert_eq!(rx.recv().await.as_deref(), Some("old"));

        // Let the watch be retried, then wait for a real file event.
        sleep(Duration::from_secs(60)).await;
        tokio::time::resume();
        std::fs::write(&file, "new")?;
        let reloaded =
            tokio::time::timeout(Duration::from_secs(10), rx.recv()).await?;
        assert_eq!(reloaded.as_deref(), Some("new"));
        Ok(())
    }
}
