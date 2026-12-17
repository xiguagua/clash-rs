use crate::{
    app::remote_content_manager::providers::{
        ThreadSafeProviderVehicle, fetcher::Fetcher,
    },
    config::{internal::listener::InboundOpts, yaml},
};
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// The YAML structure expected at the provider URL / file.
///
/// ```yaml
/// listeners:
///   - name: ss-node
///     type: shadowsocks
///     listen: 0.0.0.0
///     port: 8901
///     allow-lan: true
///     cipher: 2022-blake3-aes-256-gcm
///     password: "base64key"
///     udp: true
/// ```
#[derive(Serialize, Deserialize, Debug, Clone)]
struct ProviderScheme {
    listeners: Option<Vec<InboundOpts>>,
}

type InboundUpdater =
    Box<dyn Fn(Vec<InboundOpts>) -> BoxFuture<'static, ()> + Send + Sync + 'static>;
type InboundParser =
    Box<dyn Fn(&[u8]) -> anyhow::Result<Vec<InboundOpts>> + Send + Sync + 'static>;

pub struct InboundSetProvider {
    fetcher: Fetcher<InboundUpdater, InboundParser>,
}

impl InboundSetProvider {
    pub fn new(
        name: String,
        interval: Duration,
        vehicle: ThreadSafeProviderVehicle,
        on_update: impl Fn(Vec<InboundOpts>) -> BoxFuture<'static, ()>
        + Send
        + Sync
        + 'static,
        cancel_token: &CancellationToken,
    ) -> Self {
        let n = name.clone();
        let parser: InboundParser = Box::new(move |input: &[u8]| {
            let scheme: ProviderScheme = yaml::parse(input)
                .map_err(anyhow::Error::from)
                .and_then(|value| Ok(serde_yaml::from_value(value)?))
                .map_err(|e| {
                    anyhow::anyhow!("inbound provider {n} parse error: {e}")
                })?;
            let mut opts = scheme.listeners.unwrap_or_default();
            if let Some(root) = crate::config::safe_paths::SafePaths::current() {
                for listener in &mut opts {
                    root.inbound(listener)?;
                }
            }
            Ok(opts)
        });

        let updater: InboundUpdater = Box::new(move |opts| on_update(opts));

        Self {
            fetcher: Fetcher::new(name, interval, vehicle, parser, Some(updater))
                .with_cancel_token(cancel_token),
        }
    }

    /// A failed first load is returned, and retried in the background.
    pub async fn initialize(&self) -> anyhow::Result<()> {
        self.fetcher.start().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::remote_content_manager::providers::{
        MockProviderVehicle, ProviderVehicleType,
    };
    use std::sync::Arc;
    use tokio::sync::Mutex;

    fn make_vehicle(content: &'static [u8]) -> Arc<MockProviderVehicle> {
        let tmp = std::env::temp_dir()
            .join(format!("inbound_provider_test_{}", uuid::Uuid::new_v4()));
        std::fs::write(&tmp, content).unwrap();
        let mut mock = MockProviderVehicle::new();
        mock.expect_path()
            .return_const(tmp.to_str().unwrap().to_owned());
        mock.expect_read().returning(move || Ok(content.to_vec()));
        mock.expect_typ().return_const(ProviderVehicleType::File);
        Arc::new(mock)
    }

    #[tokio::test]
    async fn test_initialize_parses_opts_and_calls_on_update() {
        let yaml = b"\
listeners:
  - name: socks-test
    type: socks
    listen: 0.0.0.0
    port: 1080
    udp: true
";
        let vehicle = make_vehicle(yaml);
        let received: Arc<Mutex<Vec<InboundOpts>>> = Arc::new(Mutex::new(vec![]));
        let received_clone = received.clone();

        let provider = InboundSetProvider::new(
            "test".to_owned(),
            Duration::ZERO,
            vehicle,
            move |opts| {
                let received = received_clone.clone();
                Box::pin(async move {
                    received.lock().await.extend(opts);
                })
            },
            &CancellationToken::new(),
        );

        provider.initialize().await.unwrap();

        let called = received.lock().await;
        assert_eq!(called.len(), 1);
        assert_eq!(called[0].common_opts().name, "socks-test");
        assert_eq!(called[0].common_opts().port, 1080);
    }

    #[tokio::test]
    async fn merge_keys_are_resolved() -> anyhow::Result<()> {
        let vehicle = make_vehicle(
            b"base: &base {type: socks, listen: 0.0.0.0, port: 1}
listeners: [{name: merged, port: 2, <<: *base}]",
        );
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let provider = InboundSetProvider::new(
            "test".to_owned(),
            Duration::ZERO,
            vehicle,
            move |opts| {
                let _ = tx.send(opts);
                Box::pin(async {})
            },
            &CancellationToken::new(),
        );

        provider.initialize().await?;
        let opts = rx.recv().await.unwrap_or_default();
        let loaded: Vec<_> = opts
            .iter()
            .map(|o| (o.common_opts().name.as_str(), o.common_opts().port))
            .collect();
        assert_eq!(loaded, [("merged", 2)]);
        Ok(())
    }

    #[tokio::test]
    async fn test_invalid_entry_fails_provider_load() {
        let yaml = b"\
listeners:
  - name: valid
    type: socks
    listen: 0.0.0.0
    port: 1080
    udp: true
  - name: invalid
    type: unknown-protocol
    listen: 0.0.0.0
    port: 9999
";
        let vehicle = make_vehicle(yaml);
        let received: Arc<Mutex<Vec<InboundOpts>>> = Arc::new(Mutex::new(vec![]));
        let received_clone = received.clone();

        let provider = InboundSetProvider::new(
            "test".to_owned(),
            Duration::ZERO,
            vehicle,
            move |opts| {
                let received = received_clone.clone();
                Box::pin(async move {
                    received.lock().await.extend(opts);
                })
            },
            &CancellationToken::new(),
        );

        // Any unknown type in the provider file now fails the whole load at
        // parse time.
        assert!(provider.initialize().await.is_err());
    }

    #[tokio::test]
    async fn test_empty_listeners_calls_on_update_with_empty_vec() {
        let yaml = b"listeners:\n";
        let vehicle = make_vehicle(yaml);
        let called = Arc::new(Mutex::new(false));
        let called_clone = called.clone();

        let provider = InboundSetProvider::new(
            "test".to_owned(),
            Duration::ZERO,
            vehicle,
            move |opts| {
                let called = called_clone.clone();
                Box::pin(async move {
                    assert!(opts.is_empty());
                    *called.lock().await = true;
                })
            },
            &CancellationToken::new(),
        );

        provider.initialize().await.unwrap();
        assert!(*called.lock().await);
    }

    #[tokio::test(start_paused = true)]
    async fn failed_first_load_is_retried() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let mut vehicle = MockProviderVehicle::new();
        vehicle
            .expect_path()
            .return_const(dir.path().join("cache").to_string_lossy().into_owned());
        vehicle.expect_typ().return_const(ProviderVehicleType::Http);
        vehicle
            .expect_read()
            .times(1)
            .returning(|| Err(std::io::Error::other("offline")));
        vehicle.expect_read().returning(|| {
            Ok(
                b"listeners: [{name: a, type: socks, listen: 0.0.0.0, port: 1}]"
                    .to_vec(),
            )
        });
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let provider = InboundSetProvider::new(
            "test".to_owned(),
            Duration::ZERO,
            Arc::new(vehicle),
            move |opts| {
                let _ = tx.send(opts.len());
                Box::pin(async {})
            },
            &CancellationToken::new(),
        );

        assert!(provider.initialize().await.is_err());
        let installed =
            tokio::time::timeout(Duration::from_secs(60), rx.recv()).await?;
        assert_eq!(installed, Some(1));
        Ok(())
    }
}
