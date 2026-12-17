use anyhow::{Context, anyhow};
use clash_lib::{Config, Options, shutdown, start_scaffold};
use futures::StreamExt;
use std::{net::TcpListener, time::Duration};

mod common;

/// The level of the first probe event that `/logs` delivers.
async fn first_probe_level(port: u16) -> anyhow::Result<String> {
    let url = format!("ws://127.0.0.1:{port}/logs");
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await?;
    tracing::debug!(target: "clash_lib", "restart probe");
    tracing::info!(target: "clash_lib", "restart probe");
    while let Some(message) = ws.next().await {
        let event: serde_json::Value = serde_json::from_str(message?.to_text()?)?;
        if event["payload"] == "restart probe" {
            return Ok(event["type"].as_str().context("no type")?.to_owned());
        }
    }
    Err(anyhow!("log stream ended"))
}

// The iOS app restarts the core inside one process. A separate executable, as
// the subscriber is process-wide.
#[tokio::test]
async fn restart_applies_log_level_and_keeps_log_stream() -> anyhow::Result<()> {
    let cwd = tempfile::tempdir()?;
    // `RUST_LOG` may override the level of the first run, so only check
    // restarts.
    for (run, level) in ["info", "info", "debug"].into_iter().enumerate() {
        let port = TcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port();
        let options = Options {
            config: Config::Str(format!(
                "external-controller: 127.0.0.1:{port}\nlog-level: {level}\n"
            )),
            cwd: Some(cwd.path().to_string_lossy().into_owned()),
            rt: None,
            log_file: None,
            config_path: None,
        };
        let core = std::thread::spawn(move || start_scaffold(options));
        common::wait_port_ready(port)?;
        let seen = if run == 0 {
            Ok(Ok(level.to_owned()))
        } else {
            let probe = first_probe_level(port);
            tokio::time::timeout(Duration::from_secs(10), probe).await
        };
        shutdown();
        core.join().map_err(|_| anyhow!("core panicked"))??;
        assert_eq!(seen??, level);
    }
    Ok(())
}
