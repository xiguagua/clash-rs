use std::{io, time::Duration};

use http::{HeaderMap, header};
use serde::Deserialize;

use crate::{
    app::outbound::manager::ThreadSafeOutboundManager,
    proxy::{AnyOutboundHandler, OutboundType},
};

/// Shared query-string parameters for all latency-test endpoints.
#[derive(Deserialize)]
pub struct DelayRequest {
    pub url: String,
    pub timeout: u16,
}

/// Run `url_test` over a group's members (or the group itself for `Relay`),
/// and if the group has a latency test URL, use it as the test URL; otherwise,
/// use the provided fallback URL.
/// Returns the latency of the (possibly newly selected) active proxy if found,
/// otherwise the lowest latency among reachable members.
pub async fn group_url_test(
    outbound_manager: &ThreadSafeOutboundManager,
    proxy: AnyOutboundHandler,
    fallback_url: &str,
    timeout: Duration,
) -> std::io::Result<(Duration, Duration)> {
    let group = proxy.try_as_group_handler().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "proxy is not a group")
    })?;
    let latency_test_url = group.get_latency_test_url();
    let test_url = latency_test_url.as_deref().unwrap_or(fallback_url);
    let members = group.get_proxies().await;

    // Relay chains its members together, so only probing the relay handler
    // itself measures the actual chain latency.
    if matches!(proxy.proto(), OutboundType::Relay) {
        let targets = [vec![proxy.clone()], members].concat();
        let results = outbound_manager
            .url_test(&targets, test_url, timeout, true)
            .await;
        return match results
            .first()
            .ok_or_else(|| io::Error::other("no proxies in group"))?
        {
            Ok(latency) => Ok(*latency),
            Err(err) => Err(io::Error::other(err.to_string())),
        };
    }

    if members.is_empty() {
        return Err(io::Error::other("no proxies in group"));
    }

    // 先对所有成员执行测速, 更新 proxy_manager 中的延迟数据;
    // 不把 group 自身拼进测速列表, 避免对当前活跃节点重复测速一次。
    // force_fastest 必须在 url_test 完成后才调用, 否则测速期间并发的
    // connect_stream 调用会消费 force_switch 标志, 但此时延迟数据还是旧的,
    // 导致切换到旧数据中的"最快"节点而非刚测出的最快节点。
    let results = outbound_manager
        .url_test(&members, test_url, timeout, true)
        .await;

    // 测速已完成, 延迟数据已更新到 proxy_manager, 现在设置 force_switch,
    // 随后立刻调用 get_active_proxy() 触发切到本次测出的最快节点并返回其延迟。
    group.force_fastest();

    let active_idx = group
        .get_active_proxy()
        .await
        .and_then(|active| members.iter().position(|p| p.name() == active.name()));

    let selected: std::io::Result<(Duration, Duration)> =
        if let Some(idx) = active_idx {
            match results.get(idx) {
                Some(Ok(latency)) => Ok(*latency),
                Some(Err(err)) => Err(io::Error::other(err.to_string())),
                None => Err(io::Error::other(
                    "missing latency result for active proxy",
                )),
            }
        } else if let Some(best) = results
            .iter()
            .filter_map(|r| r.as_ref().ok().copied())
            .min_by_key(|(actual, _)| *actual)
        {
            // Groups without a single active proxy (e.g. LoadBalance, Smart).
            Ok(best)
        } else if let Some(Err(err)) = results.first() {
            Err(io::Error::other(err.to_string()))
        } else {
            Err(io::Error::other("no proxies in group"))
        };

    // 将最终选中节点的测速结果同步写入 group 自身的 alive/history,
    // 保证 GET /proxies 中 group 的状态与延迟历史仍然准确。
    outbound_manager
        .report_group_delay(proxy.name(), &selected)
        .await;

    selected
}

pub fn is_request_websocket(header: &HeaderMap) -> bool {
    header
        .get(header::CONNECTION)
        .and_then(|x| x.to_str().ok().map(|x| x.to_ascii_lowercase()))
        // Firefox sends "Connection: keep-alive, Upgrade"
        .is_some_and(|x| x.contains(&"upgrade".to_ascii_lowercase()))
        && header
            .get(header::UPGRADE)
            .and_then(|x| x.to_str().ok().map(|x| x.to_ascii_lowercase()))
            == Some("websocket".to_ascii_lowercase())
}
