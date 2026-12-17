use crate::{Error, app::mmdb::DEFAULT_COUNTRY_MMDB_DOWNLOAD_URL};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, OnceLock},
};
use tokio::sync::RwLock;
use tracing::debug;

use crate::{
    Config,
    app::{
        dns,
        dns::{ClashResolver, PendingMmdb, SystemResolver},
        http_client::HttpClient,
        mmdb, profile,
    },
};

pub fn root_dir() -> PathBuf {
    let mut root = PathBuf::from(env!("CARGO_MANIFEST_DIR").to_owned());
    // remove the clash-lib
    root.pop();
    root
}

pub fn test_config_base_dir() -> PathBuf {
    root_dir().join("clash-bin/tests/data/config")
}

// load the config from test dir
// and return the dns resolver for the proxy
pub async fn build_dns_resolver() -> anyhow::Result<Arc<dyn ClashResolver>> {
    let root = root_dir();
    let test_base_dir = test_config_base_dir();
    let config_path = test_base_dir
        .join("empty.yaml")
        .to_str()
        .unwrap()
        .to_owned();
    let config = Config::File(config_path).try_parse()?;
    let mmdb_path = test_base_dir.join("Country.mmdb");
    let system_resolver = Arc::new(
        SystemResolver::new(false).map_err(|x| Error::DNSError(x.to_string()))?,
    );
    let client = HttpClient::new(system_resolver, None, None)
        .map_err(|x| Error::DNSError(x.to_string()))?;

    let mmdb: Arc<dyn mmdb::MmdbLookupTrait + Send + Sync> = Arc::new(
        mmdb::Mmdb::new(
            mmdb_path,
            config
                .general
                .mmdb_download_url
                .unwrap_or(DEFAULT_COUNTRY_MMDB_DOWNLOAD_URL.to_string()),
            client,
        )
        .await?,
    );
    let pending_mmdb: PendingMmdb = Arc::new(OnceLock::new());
    let _ = pending_mmdb.set(mmdb);

    debug!("initializing cache store");
    let cache_store = profile::ThreadSafeCacheFile::new(
        root.join("cache.db").as_path().to_str().unwrap(),
        config.profile.store_selected,
    );

    let dns_resolver = Arc::new(
        dns::EnhancedResolver::new(
            config.dns,
            cache_store,
            Some(pending_mmdb),
            Arc::new(RwLock::new(HashMap::new())),
            None,
            None,
        )
        .await,
    );

    Ok(dns_resolver)
}
