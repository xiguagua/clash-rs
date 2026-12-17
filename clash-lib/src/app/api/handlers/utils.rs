use std::{io, time::Duration};

use http::{HeaderMap, header};
use serde::Deserialize;

use crate::{
    app::outbound::manager::ThreadSafeOutboundManager, proxy::AnyOutboundHandler,
};

/// Shared query-string parameters for all latency-test endpoints.
#[derive(Deserialize)]
pub struct DelayRequest {
    pub url: String,
    pub timeout: u16,
}

fn resolve_latency_test_url<'a>(
    group_url: Option<&'a str>,
    fallback_url: &'a str,
) -> &'a str {
    group_url
        .filter(|u| !u.trim().is_empty())
        .unwrap_or(fallback_url)
}

/// Run `url_test` over a group proxy and all its members, and if the group has
/// a non-empty latency test URL, use it as the test URL; otherwise, use the
/// provided fallback URL.
/// Returns the latency of the group active proxy if found, otherwise the
/// latency of the group itself.
pub async fn group_url_test(
    outbound_manager: &ThreadSafeOutboundManager,
    proxy: AnyOutboundHandler,
    fallback_url: &str,
    timeout: Duration,
) -> std::io::Result<(Duration, Duration)> {
    let group = proxy.try_as_group_handler().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "proxy is not a group")
    })?;
    let members = group.get_proxies().await;
    let active_proxy = group.get_active_proxy().await;
    let active_idx = active_proxy
        .as_ref()
        .and_then(|active| members.iter().position(|p| p.name() == active.name()));

    let proxy_for_test = proxy.clone();

    // Before `force_fastest`: a concurrent `connect_stream` uses up its flag,
    // and would switch to the fastest node of the old delays.
    let results = outbound_manager
        .url_test(
            &[vec![proxy_for_test], members].concat(),
            resolve_latency_test_url(
                group.group().test_url.as_deref(),
                fallback_url,
            ),
            timeout,
            true,
        )
        .await;

    // The next `fastest()` ignores the tolerance and takes the lowest delay.
    group.force_fastest();

    // if found active proxy, return the latency of the active proxy, otherwise
    // return the latency of the first proxy (which is the latency of the
    // group).
    let result = if let Some(idx) = active_idx {
        results
            .get(idx + 1)
            .or_else(|| results.first())
            .ok_or_else(|| {
                io::Error::other("missing latency result for active proxy")
            })?
    } else {
        results
            .first()
            .ok_or_else(|| io::Error::other("no proxies in group"))?
    };

    match result {
        Ok(latency) => Ok(*latency),
        Err(err) => Err(io::Error::other(err.to_string())),
    }
}

pub fn is_request_websocket(header: &HeaderMap) -> bool {
    header
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|x| x.to_str().ok())
        // Firefox sends "Connection: keep-alive, Upgrade"
        .any(|x| x.to_ascii_lowercase().contains("upgrade"))
        && header
            .get(header::UPGRADE)
            .and_then(|x| x.to_str().ok().map(|x| x.to_ascii_lowercase()))
            == Some("websocket".to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::resolve_latency_test_url;

    #[test]
    fn empty_or_whitespace_group_url_falls_back_to_request_url() {
        let fallback = "https://www.gstatic.com/generate_204";
        assert_eq!(resolve_latency_test_url(None, fallback), fallback);
        assert_eq!(resolve_latency_test_url(Some(""), fallback), fallback);
        assert_eq!(resolve_latency_test_url(Some("   "), fallback), fallback);
        assert_eq!(
            resolve_latency_test_url(
                Some("http://cp.cloudflare.com/generate_204"),
                fallback,
            ),
            "http://cp.cloudflare.com/generate_204"
        );
    }
}
