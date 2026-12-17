use crate::{Config, Options, StartupOverrides, TokioRuntime, shutdown, start_scaffold};
use std::{sync::Once, thread, time::Duration};

static INIT: Once = Once::new();

#[test]
fn tokio_runtime_with_threads_mapping() {
    assert_eq!(TokioRuntime::with_threads(0), TokioRuntime::MultiThread);
    assert_eq!(TokioRuntime::with_threads(1), TokioRuntime::SingleThread);
    assert_eq!(
        TokioRuntime::with_threads(2),
        TokioRuntime::MultiThreadWithWorkers(2)
    );
    assert_eq!(
        TokioRuntime::with_threads(4),
        TokioRuntime::MultiThreadWithWorkers(4)
    );
}

#[test]
fn tokio_runtime_build_honors_worker_count() -> std::io::Result<()> {
    let single = TokioRuntime::SingleThread.build()?;
    assert_eq!(
        single.handle().runtime_flavor(),
        tokio::runtime::RuntimeFlavor::CurrentThread
    );

    let two = TokioRuntime::MultiThreadWithWorkers(2).build()?;
    assert_eq!(
        two.handle().runtime_flavor(),
        tokio::runtime::RuntimeFlavor::MultiThread
    );
    assert_eq!(two.metrics().num_workers(), 2);

    let clamped = TokioRuntime::MultiThreadWithWorkers(0).build()?;
    assert_eq!(
        clamped.handle().runtime_flavor(),
        tokio::runtime::RuntimeFlavor::MultiThread
    );
    assert_eq!(clamped.metrics().num_workers(), 1);
    Ok(())
}

/// `dns.respect-rules` makes the resolver and the router reference each
/// other, so a replaced configuration is never dropped.
#[tokio::test(start_paused = true)]
async fn stopped_components_stop_rule_providers() {
    crate::setup_default_crypto_provider();
    let cwd = tempfile::tempdir().unwrap();
    let config = Config::Str(
        serde_json::json!({
            "dns": {
                "enable": true,
                "respect-rules": true,
                "nameserver": ["127.0.0.1"],
                "default-nameserver": ["127.0.0.1"],
                "proxy-server-nameserver": ["127.0.0.1"],
            },
            "rule-providers": {
                "late": {
                    "type": "file",
                    "behavior": "domain",
                    "format": "text",
                    "path": "late.txt",
                }
            },
            "rules": ["RULE-SET,late,DIRECT"],
        })
        .to_string(),
    )
    .try_parse()
    .unwrap();
    let components =
        super::create_components(cwd.path().into(), "cache.db", config, None)
            .await
            .unwrap();
    let provider = components.router.get_rule_providers()["late"].clone();
    tokio::time::sleep(Duration::from_secs(1)).await;

    components.stop_listeners().await;
    drop(components);
    std::fs::write(cwd.path().join("late.txt"), "+.example.com").unwrap();
    tokio::time::sleep(Duration::from_secs(60)).await;

    let sess = crate::session::Session {
        destination: crate::session::SocksAddr::Domain(
            "www.example.com".to_owned(),
            443,
        ),
        ..Default::default()
    };
    assert!(!provider.search(&sess));
}

/// With DNS, the registry and the resolver hold each other, so dropping a
/// rejected configuration is not enough.
#[tokio::test]
async fn rejected_config_stops_its_health_checks() -> anyhow::Result<()> {
    crate::setup_default_crypto_provider();
    let cwd = tempfile::tempdir()?;
    std::fs::write(
        cwd.path().join("nodes.yaml"),
        "proxies: [{name: node, type: direct}]",
    )?;
    let target = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let config = Config::Str(format!(
            "dns: {{enable: true, nameserver: [127.0.0.1:1]}}\nmmdb: \
             missing.mmdb\nmmdb-download-url: 'bad://x'\n\
             proxy-providers: {{p: {{type: file, path: nodes.yaml, health-check: \
             {{enable: true, lazy: false, interval: 1, url: 'http://{}'}}}}}}\n\
             proxy-groups: [{{name: g, type: select, use: [p]}}]",
            target.local_addr()?
        ))
    .try_parse()?;
    let result =
        super::create_components(cwd.path().into(), "cache.db", config, None).await;
    assert!(result.is_err());

    // Checks that were under way may still connect.
    let pending = async {
        loop {
            let _ = target.accept().await;
        }
    };
    let _ = tokio::time::timeout(Duration::from_millis(500), pending).await;
    let check = tokio::time::timeout(Duration::from_secs(2), target.accept());
    assert!(check.await.is_err(), "still checked");
    Ok(())
}

/// Connections opened before a reload keep running.
#[tokio::test(start_paused = true)]
async fn reload_keeps_the_statistics() -> anyhow::Result<()> {
    crate::setup_default_crypto_provider();
    let cwd = tempfile::tempdir()?;
    let create = async |active: Option<&super::RuntimeComponents>| {
        let config = Config::Str("mode: direct".into()).try_parse()?;
        super::create_components(cwd.path().into(), "cache.db", config, active).await
    };
    let old = create(None).await?;
    let manager = old.statistics_manager.clone();

    let new = create(Some(&old)).await?;
    old.stop_listeners().await;
    drop(old);
    assert!(std::sync::Arc::ptr_eq(&manager, &new.statistics_manager));
    manager.push_uploaded(7);
    // The speed is still sampled.
    tokio::time::timeout(Duration::from_secs(5), async {
        while manager.now().0 != 7 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await?;
    Ok(())
}

#[tokio::test]
async fn stopped_components_do_not_listen_again() -> anyhow::Result<()> {
    crate::setup_default_crypto_provider();
    let cwd = tempfile::tempdir()?;
    let config = Config::Str(
        "listeners: [{name: a, type: http, listen: 127.0.0.1, port: 0}]".into(),
    )
    .try_parse()?;
    let components =
        super::create_components(cwd.path().into(), "cache.db", config, None)
            .await?;
    let manager = &components.inbound_manager;
    for stopped in [false, true] {
        if stopped {
            components.stop_listeners().await;
        }
        // Looks right after the listener task is spawned.
        let (restarted, listeners) =
            tokio::join!(manager.restart(), manager.get_listeners());
        restarted?;
        assert_eq!(listeners.len(), 1);
        assert_ne!(listeners[0].active, stopped);
    }
    Ok(())
}

#[cfg(feature = "tun")]
#[tokio::test(start_paused = true)]
async fn failed_tun_activation_preserves_settings_and_releases_resources() {
    use std::net::TcpListener;

    crate::setup_default_crypto_provider();
    let cwd = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let provider_path = cwd.path().join("inbound-provider.yaml");
    std::fs::write(
        &provider_path,
        format!(
            "listeners:\n  - {{name: candidate-socks, type: socks, listen: \
             127.0.0.1, port: {}}}\n",
            addr.port(),
        ),
    )
    .unwrap();
    let old = crate::proxy::anytls::duplex_buffer_size();
    let candidate = old + 19;
    let mut config = Config::Str(
        serde_json::json!({
            "tun": {"enable": false, "device": "invalid://test"},
            "experimental": {"anytls-duplex-buffer-size": candidate},
            "inbound-providers": {
                "candidate": {"type": "file", "path": provider_path}
            }
        })
        .to_string(),
    )
    .try_parse()
    .unwrap();
    // Exercise activation after profile validation has completed.
    config.tun.enable = true;
    let components =
        super::create_components(cwd.path().into(), "cache.db", config, None)
            .await
            .unwrap();
    let statistics = std::sync::Arc::downgrade(&components.statistics_manager);
    let activation = components.tun_runner.start().await;
    assert!(
        components
            .stop_on_failed_activation(activation)
            .await
            .is_err()
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(crate::proxy::anytls::duplex_buffer_size(), old);
    assert!(
        TcpListener::bind(addr).is_ok(),
        "a provider listener of the discarded config was started"
    );

    drop(components);
    tokio::time::timeout(Duration::from_secs(2), async {
        while statistics.strong_count() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the discarded statistics manager still has an owner");
}

/// A stuck inbound provider download holds up neither a reload nor the
/// shutdown, which releases the listener another provider started.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_does_not_wait_for_a_stalled_inbound_provider() {
    use std::net::TcpListener;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    crate::setup_default_crypto_provider();
    let free_port = || {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    };
    // Binding the port to probe it could keep the listener from starting.
    let listening = async |port: u16| {
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
    };
    let cwd = tempfile::tempdir().unwrap();
    let (api, candidate) = (free_port(), free_port());
    // Providers load one after another, in no set order. The first
    // download gets a listener at once; the second waits to be released.
    let listeners = format!(
        "listeners:\n  - {{name: candidate, type: socks, listen: 127.0.0.1, port: \
         {candidate}}}\n"
    );
    let stall = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_addr = stall.local_addr().unwrap();
    let release = std::sync::Arc::new(tokio::sync::Notify::new());
    let released = release.clone();
    tokio::spawn(async move {
        for body in [listeners, "listeners: []\n".to_owned()] {
            let (mut conn, _) = stall.accept().await.unwrap();
            let mut buf = [0; 4096];
            let _ = conn.read(&mut buf).await;
            if body.starts_with("listeners: []") {
                released.notified().await;
            }
            let _ = conn
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: \
                         close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await;
        }
    });

    let controller = format!("127.0.0.1:{api}");
    let config = Config::Str(
        serde_json::json!({"external-controller": controller}).to_string(),
    )
    .try_parse()
    .unwrap();
    let token = tokio_util::sync::CancellationToken::new();
    let (log_tx, _) = tokio::sync::broadcast::channel(16);
    let instance = tokio::spawn(super::start(
        config,
        cwd.path().to_string_lossy().into_owned(),
        None,
        log_tx,
        token.clone(),
        StartupOverrides::default(),
    ));
    let client = reqwest::Client::new();
    let configs = format!("http://{controller}/configs");
    tokio::time::timeout(Duration::from_secs(10), async {
        while client.get(&configs).send().await.is_err() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the API never came up");

    let reload = serde_json::json!({
        "external-controller": controller,
        "inbound-providers": {
            "first": {
                "type": "http",
                "url": format!("http://{stall_addr}/a.yaml"),
                "path": "a.yaml",
                "interval": 3600
            },
            "second": {
                "type": "http",
                "url": format!("http://{stall_addr}/b.yaml"),
                "path": "b.yaml",
                "interval": 3600
            }
        }
    });
    tokio::spawn(
        client
            .put(&configs)
            .header("content-type", "application/json")
            .body(serde_json::json!({"payload": reload.to_string()}).to_string())
            .send(),
    );
    tokio::time::timeout(Duration::from_secs(10), async {
        while !listening(candidate).await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the reload never started the candidate listener");

    token.cancel();
    let result = tokio::time::timeout(Duration::from_secs(10), instance)
        .await
        .expect("start did not return after its shutdown timeout")
        .unwrap();
    assert!(result.is_ok(), "{result:?}");
    assert!(
        !listening(candidate).await,
        "the candidate listener was left running"
    );

    release.notify_one();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !listening(candidate).await,
        "a listener started after the shutdown"
    );
}

#[test]
fn tun_resolves_outbound_interface_by_name_and_address() {
    use network_interface::{NetworkInterface, NetworkInterfaceConfig};
    let (name, address, index) = NetworkInterface::show()
        .unwrap()
        .into_iter()
        .find_map(|iface| {
            Some((
                iface.name,
                iface.addr.first()?.ip().to_string(),
                iface.index,
            ))
        })
        .expect("local interface with an IP address");
    for (key, value) in [("interface", name), ("interface-name", address)] {
        let profile = serde_json::json!({(key): value});
        let cfg = Config::Str(profile.to_string()).try_parse().unwrap();
        assert_eq!(
            cfg.general.interface.unwrap().resolve().unwrap().index,
            index
        );
    }
}

#[test]
fn tun_outbound_interface_detection_respects_profile() {
    let selected = |yaml: &str| {
        let config = Config::Str(yaml.into()).try_parse_strict().unwrap();
        crate::components::tun_outbound_interface(&config)
            .map(|iface| iface.map(|i| i.index))
    };
    let detected = crate::app::net::get_outbound_interface()
        .map(|i| i.index)
        .filter(|_| !cfg!(any(target_os = "ios", target_os = "tvos")));
    assert_eq!(selected("tun: {enable: true}").unwrap(), detected);
    assert_eq!(
        selected("tun: {enable: true, auto-detect-interface: true}").unwrap(),
        detected
    );
    assert_eq!(
        selected("tun: {enable: true, auto-detect-interface: false}").unwrap(),
        None
    );
    assert!(
        selected(
            "interface: missing-clashrs-test-interface\ntun: {enable: true, \
             auto-detect-interface: false}"
        )
        .is_err()
    );
}

#[tokio::test]
async fn tun_rejects_invalid_outbound_interface_selection() {
    crate::setup_default_crypto_provider();
    let cwd = tempfile::tempdir().unwrap();
    let (interface, expected) = if cfg!(target_os = "freebsd") {
        ("lo0", "unsupported on FreeBSD")
    } else {
        ("missing-clashrs-test-interface", "not found")
    };
    let config =
        Config::Str(format!("tun: {{enable: true}}\ninterface: {interface}"))
            .try_parse()
            .unwrap();
    let result =
        super::create_components(cwd.path().into(), "cache.db", config, None).await;
    assert!(matches!(
        result,
        Err(crate::Error::InvalidConfig(message))
            if message.contains(interface) && message.contains(expected)
    ));
}

#[tokio::test]
async fn interface_name_binds_outbound_sockets_without_tun() {
    use network_interface::{NetworkInterface, NetworkInterfaceConfig};
    crate::setup_default_crypto_provider();
    let cwd = tempfile::tempdir().unwrap();
    let name = NetworkInterface::show()
        .unwrap()
        .into_iter()
        .find(|iface| !iface.addr.is_empty())
        .expect("an interface with an address")
        .name;
    let bound = |interface: String| {
        let config = Config::Str(format!("interface: '{interface}'"))
            .try_parse()
            .unwrap();
        let cwd = cwd.path().to_path_buf();
        async move {
            let components = super::create_components(cwd, "cache.db", config, None)
                .await
                .unwrap();
            components
                .default_interface
                .read()
                .await
                .as_ref()
                .map(|iface| iface.name.clone())
        }
    };
    assert_eq!(bound(name.clone()).await, Some(name));
    assert_eq!(bound("missing-clashrs-test-interface".into()).await, None);
}

#[test]
fn startup_overrides_respect_each_new_configuration() -> crate::Result<()> {
    let overrides = StartupOverrides {
        controller_ipc: Some("from-cli".into()),
        #[cfg(windows)]
        controller_pipe_sddl: None,
        compatibility: true,
        standalone: false,
        launch_dir: None,
    };
    assert_eq!(overrides.profile_cache_name(), "clash-rs-cache.db");
    assert_eq!(StartupOverrides::default().profile_cache_name(), "cache.db");
    let mut custom = Config::Str(
        "external-controller: ''\nexternal-controller-ipc: from-yaml\nmmdb: \
         custom.mmdb\ngeosite: custom.dat"
            .into(),
    )
    .try_parse()?;
    StartupOverrides::default().apply(&mut custom);
    assert_eq!(
        custom.general.controller.external_controller_ipc.as_deref(),
        Some("from-yaml")
    );
    assert!(custom.general.controller.external_controller.is_none());
    overrides.apply(&mut custom);
    assert_eq!(
        custom.general.controller.external_controller_ipc.as_deref(),
        Some("from-cli")
    );
    assert_eq!(custom.general.mmdb.as_deref(), Some("custom.mmdb"));
    assert_eq!(custom.general.geosite.as_deref(), Some("custom.dat"));

    let mut fresh = Config::Str("{}".into()).try_parse()?;
    StartupOverrides::default().apply(&mut fresh);
    assert!(fresh.general.controller.external_controller_ipc.is_none());
    assert!(fresh.general.mmdb.is_none() && fresh.general.geosite.is_none());
    overrides.apply(&mut fresh);
    assert_eq!(
        fresh.general.controller.external_controller_ipc.as_deref(),
        Some("from-cli")
    );
    assert_eq!(fresh.general.mmdb.as_deref(), Some("Country.mmdb"));
    assert_eq!(fresh.general.geosite.as_deref(), Some("geosite.dat"));
    Ok(())
}

pub fn initialize() {
    INIT.call_once(|| {
        env_logger::init();
        crate::setup_default_crypto_provider();
    });
}

#[test]
fn start_and_stop() {
    let conf = r#"
        socks-port: 7891
        bind-address: 127.0.0.1
        mmdb: "tests/data/Country.mmdb"
        proxies:
          - {name: DIRECT_alias, type: direct}
          - {name: REJECT_alias, type: reject}
        "#;

    let handle = thread::spawn(|| {
        start_scaffold(Options {
            config: Config::Str(conf.to_string()),
            cwd: None,
            rt: None,
            log_file: None,
            config_path: None,
        })
        .unwrap()
    });

    thread::spawn(|| {
        thread::sleep(Duration::from_secs(3));
        assert!(shutdown());
    });

    handle.join().unwrap();
}

#[tokio::test]
async fn reload_rebinds_the_connections_of_earlier_configs() -> anyhow::Result<()> {
    use network_interface::{NetworkInterface, NetworkInterfaceConfig};
    crate::setup_default_crypto_provider();
    let cwd = tempfile::tempdir()?;
    let name = NetworkInterface::show()?
        .into_iter()
        .find(|iface| !iface.addr.is_empty())
        .ok_or_else(|| anyhow::anyhow!("no interface with an address"))?
        .name;
    let load = async |config: &str, active: Option<&super::RuntimeComponents>| {
        let config = Config::Str(config.into()).try_parse()?;
        super::create_components(cwd.path().into(), "cache.db", config, active).await
    };
    let used = async |components: &super::RuntimeComponents| {
        let interface = components.dispatcher.default_interface().read().await;
        interface.as_ref().map(|iface| iface.name.clone())
    };

    let first = load("mode: rule", None).await?;
    first.apply_runtime_settings().await;
    let bound = format!("interface: '{name}'");
    let other_instance = load(&bound, None).await?;
    assert_eq!(used(&other_instance).await.as_ref(), Some(&name));
    let second = load(&bound, Some(&first)).await?;
    assert_eq!(used(&first).await, None, "not active yet");

    second.apply_runtime_settings().await;
    assert_eq!(used(&first).await.as_ref(), Some(&name));
    assert_eq!(used(&second).await.as_ref(), Some(&name));

    let third = load("mode: rule", Some(&second)).await?;
    third.apply_runtime_settings().await;
    assert_eq!(used(&first).await, None);
    assert_eq!(used(&other_instance).await.as_ref(), Some(&name));
    Ok(())
}
