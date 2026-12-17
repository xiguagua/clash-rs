use std::{io, sync::Arc};

use async_trait::async_trait;
use tracing::debug;

use crate::{
    app::dns::ThreadSafeDNSResolver,
    common::errors::new_io_error,
    proxy::{
        AnyOutboundHandler, ConnectedDatagram, ConnectedStream, ConnectorType,
        DialWithConnector, OutboundHandler, OutboundType,
        group::{Group, GroupProxyAPIResponse},
        utils::{
            ProxyConnector, RemoteConnector, provider_helper::any_provider_empty,
        },
    },
    session::Session,
};

pub struct Handler {
    group: Group,
}

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Relay")
            .field("name", &self.group.name)
            .finish()
    }
}

impl Handler {
    #[allow(clippy::new_ret_no_self)]
    pub fn new(group: Group) -> AnyOutboundHandler {
        Arc::new(Self { group })
    }

    async fn get_proxies(&self, touch: bool) -> Vec<AnyOutboundHandler> {
        // Never shorten the chain because a provider has not loaded yet.
        if any_provider_empty(&self.group.providers).await {
            return vec![];
        }
        self.group.proxies(touch).await
    }

    /// The last proxy of the chain, and the connector that reaches it through
    /// the others. A single proxy needs no connector.
    async fn last_hop(
        &self,
        sess: &Session,
    ) -> io::Result<(AnyOutboundHandler, Option<Box<dyn RemoteConnector>>)> {
        let mut proxies = self.get_proxies(true).await;
        let last = proxies
            .pop()
            .ok_or_else(|| new_io_error("no proxy available"))?;
        let mut connector: Option<Box<dyn RemoteConnector>> = None;
        for proxy in proxies {
            debug!("relay `{}` via proxy `{}`", self.name(), proxy.name());
            connector = Some(Box::new(ProxyConnector::new(proxy, connector, sess)));
        }
        debug!("relay `{}` via proxy `{}`", self.name(), last.name());
        Ok((last, connector))
    }
}

impl DialWithConnector for Handler {}

#[async_trait]
impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        &self.group.name
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Relay
    }

    async fn support_udp(&self) -> bool {
        let proxies = self.get_proxies(false).await;
        // From the last hop back. Most protocols carry UDP inside a TCP stream,
        // so the hops before them only have to carry TCP.
        let mut datagrams = true;
        for (hop, proxy) in proxies.iter().enumerate().rev() {
            let mut active = proxy.clone();
            while let Some(group) = active.try_as_group_handler() {
                match group.get_active_proxy().await {
                    Some(next) => active = next,
                    // Load balancing may pick any member.
                    None => {
                        let members = group.get_proxies().await;
                        if members.is_empty() {
                            return false;
                        }
                        for member in members.iter().filter(|_| hop > 0) {
                            if matches!(
                                member.support_connector().await,
                                ConnectorType::None
                            ) {
                                return false;
                            }
                        }
                        break;
                    }
                }
            }
            let connects = match active.support_connector().await {
                // The first hop connects on its own.
                _ if hop == 0 => true,
                ConnectorType::None => false,
                _ => match proxy.support_connector().await {
                    ConnectorType::All => true,
                    ConnectorType::Tcp => !datagrams,
                    ConnectorType::None => false,
                },
            };
            if !connects || (datagrams && !proxy.support_udp().await) {
                return false;
            }
            datagrams &= matches!(
                active.proto(),
                OutboundType::Direct
                    | OutboundType::Shadowsocks
                    | OutboundType::Socks5
            );
        }
        !proxies.is_empty()
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<ConnectedStream> {
        let (last, connector) = self.last_hop(sess).await?;
        let Some(connector) = connector else {
            let stream = last.connect_stream(sess, resolver).await?;
            return Ok(stream.through(self.name()));
        };
        Ok(last
            .connect_stream_with_connector(sess, resolver, connector.as_ref())
            .await?
            .through(self.name()))
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<ConnectedDatagram> {
        let (last, connector) = self.last_hop(sess).await?;
        let Some(connector) = connector else {
            let datagram = last.connect_datagram(sess, resolver).await?;
            return Ok(datagram.through(self.name()));
        };
        Ok(last
            .connect_datagram_with_connector(sess, resolver, connector.as_ref())
            .await?
            .through(self.name()))
    }

    async fn support_connector(&self) -> ConnectorType {
        ConnectorType::None
    }

    fn try_as_group_handler(&self) -> Option<&dyn GroupProxyAPIResponse> {
        Some(self as _)
    }
}

#[async_trait]
impl GroupProxyAPIResponse for Handler {
    fn group(&self) -> &Group {
        &self.group
    }

    async fn get_proxies(&self) -> Vec<AnyOutboundHandler> {
        Handler::get_proxies(self, false).await
    }

    async fn get_active_proxy(&self) -> Option<AnyOutboundHandler> {
        None
    }
}

#[cfg(test)]
mod chain_tests {
    use super::*;
    use crate::{
        config::internal::proxy::{
            OutboundHysteria2, OutboundSocks5, OutboundTrojan,
        },
        proxy::{
            mocks::MockDummyProxyProvider,
            utils::test_utils::noop::{NoopOutboundHandler, NoopResolver},
        },
    };

    #[tokio::test]
    async fn udp_support_depends_on_the_hops_that_carry_datagrams()
    -> anyhow::Result<()> {
        use crate::{
            app::remote_content_manager::ProxyHealth,
            proxy::{direct, group::loadbalance, hysteria2, socks, trojan},
        };

        fn hop(name: &str) -> anyhow::Result<AnyOutboundHandler> {
            let options =
                format!("name: {name}, server: a.test, port: 1, udp: true");
            Ok(match name {
                "direct" => Arc::new(direct::Handler::new("direct")),
                "socks" => {
                    let config: OutboundSocks5 =
                        serde_yaml::from_str(&format!("{{{options}}}"))?;
                    Arc::new(socks::outbound::Handler::try_from(config)?)
                }
                "trojan" => {
                    let config: OutboundTrojan = serde_yaml::from_str(&format!(
                        "{{{options}, password: p}}"
                    ))?;
                    Arc::new(trojan::Handler::try_from(config)?)
                }
                "hysteria2" => {
                    let config: OutboundHysteria2 = serde_yaml::from_str(&format!(
                        "{{{options}, password: p, skip-cert-verify: true}}"
                    ))?;
                    Arc::new(hysteria2::Handler::try_from(config)?)
                }
                "balance" | "balance hysteria2" => {
                    let members = name
                        .split(' ')
                        .skip(1)
                        .map(hop)
                        .collect::<anyhow::Result<Vec<_>>>()?;
                    let mut provider = MockDummyProxyProvider::new();
                    provider.expect_proxies().returning(move || members.clone());
                    Arc::new(loadbalance::Handler::new(
                        Group {
                            name: name.into(),
                            providers: vec![Arc::new(provider)],
                            ..Default::default()
                        },
                        Default::default(),
                        ProxyHealth::for_test(Arc::new(NoopResolver)),
                    ))
                }
                _ => Arc::new(NoopOutboundHandler { name: name.into() }),
            })
        }
        for (hops, expected) in [
            (vec![], false),
            (vec!["direct"], true),
            (vec!["no-udp"], false),
            // Trojan only dials TCP through the hop before it, SOCKS5 and
            // DIRECT also send datagrams through it.
            (vec!["direct", "trojan"], true),
            (vec!["direct", "socks"], true),
            (vec!["trojan", "direct"], true),
            (vec!["no-udp", "direct"], false),
            (vec!["no-udp", "direct", "trojan"], true),
            (vec!["no-udp", "trojan"], true),
            (vec!["no-udp", "socks"], false),
            (vec!["trojan", "socks"], true),
            (vec!["trojan", "no-udp"], false),
            // Hysteria2 can't connect through another hop, but works first.
            (vec!["hysteria2", "socks"], true),
            (vec!["socks", "hysteria2"], false),
            (vec!["hysteria2"], true),
            (vec!["balance", "trojan"], false),
            (vec!["balance hysteria2", "trojan"], true),
            (vec!["direct", "balance hysteria2", "trojan"], false),
        ] {
            let proxies = hops
                .iter()
                .map(|name| hop(name))
                .collect::<anyhow::Result<Vec<_>>>()?;
            let mut provider = MockDummyProxyProvider::new();
            provider.expect_proxies().returning(move || proxies.clone());
            let relay = Handler::new(Group {
                providers: vec![Arc::new(provider)],
                ..Default::default()
            });
            assert_eq!(relay.support_udp().await, expected, "{hops:?}");
        }
        Ok(())
    }

    /// With one hop's provider still empty, the remaining hops must not be
    /// used on their own.
    #[tokio::test]
    async fn unloaded_provider_does_not_shorten_the_chain() {
        let mut loaded = MockDummyProxyProvider::new();
        loaded.expect_touch().returning(|| ());
        loaded
            .expect_proxies()
            .returning(|| vec![Arc::new(NoopOutboundHandler { name: "a".into() })]);
        let mut empty = MockDummyProxyProvider::new();
        empty.expect_touch().returning(|| ());
        empty.expect_proxies().returning(Vec::new);

        let handler = Handler::new(Group {
            providers: vec![Arc::new(loaded), Arc::new(empty)],
            ..Default::default()
        });
        let error = handler
            .connect_stream(&Session::default(), Arc::new(NoopResolver))
            .await
            .err()
            .unwrap();
        assert_eq!(error.to_string(), "no proxy available");
    }
}

#[cfg(feature = "shadowsocks")]
#[cfg(all(test, docker_test))]
mod tests {

    use super::*;
    use crate::{
        proxy::{
            mocks::MockDummyProxyProvider,
            utils::test_utils::{
                Suite,
                consts::*,
                docker_runner::{
                    DockerTestRunner, DockerTestRunnerBuilder, alloc_docker_port,
                },
                run_test_suites_and_cleanup,
            },
        },
        tests::initialize,
    };

    const PASSWORD: &str = "FzcLbKs2dY9mhL";
    const CIPHER: &str = "aes-256-gcm";

    async fn get_ss_runner(port: u16) -> anyhow::Result<DockerTestRunner> {
        let host = format!("0.0.0.0:{}", port);
        DockerTestRunnerBuilder::new()
            .image(IMAGE_SS_RUST)
            .port(port)
            .entrypoint(&["ssserver"])
            .cmd(&["-s", &host, "-m", CIPHER, "-k", PASSWORD, "-U"])
            .build()
            .await
    }

    #[tokio::test]
    async fn test_relay_1() -> anyhow::Result<()> {
        initialize();
        let port = alloc_docker_port();
        let container = get_ss_runner(port).await?;

        let container_ip = container.container_ip();

        debug!("container ip: {:?}", container_ip);
        let ss_opts = crate::proxy::shadowsocks::outbound::HandlerOptions {
            name: "test-ss".to_owned(),
            common_opts: Default::default(),
            server: container_ip.unwrap_or(LOCAL_ADDR.to_owned()),
            port,
            password: PASSWORD.to_owned(),
            cipher: CIPHER.to_owned(),
            plugin: Default::default(),
            udp: false,
        };

        let ss_handler: AnyOutboundHandler =
            Arc::new(crate::proxy::shadowsocks::outbound::Handler::new(ss_opts))
                as _;

        let mut provider = MockDummyProxyProvider::new();

        provider.expect_touch().returning(|| ());
        provider.expect_healthcheck().returning(|| ());

        provider
            .expect_proxies()
            .returning(move || vec![ss_handler.clone()]);

        let handler = Handler::new(Group {
            providers: vec![Arc::new(provider)],
            ..Default::default()
        });
        run_test_suites_and_cleanup(handler, container, Suite::all()).await
    }

    #[tokio::test]
    async fn test_relay_2() -> anyhow::Result<()> {
        initialize();
        let port = alloc_docker_port();
        let container = get_ss_runner(port).await?;

        let container_ip = container.container_ip();

        let ss_opts = crate::proxy::shadowsocks::outbound::HandlerOptions {
            name: "test-ss".to_owned(),
            common_opts: Default::default(),
            server: container_ip.unwrap_or(LOCAL_ADDR.to_owned()),
            port,
            password: PASSWORD.to_owned(),
            cipher: CIPHER.to_owned(),
            plugin: Default::default(),
            udp: false,
        };

        let ss_handler: AnyOutboundHandler =
            Arc::new(crate::proxy::shadowsocks::outbound::Handler::new(ss_opts))
                as _;

        let mut provider = MockDummyProxyProvider::new();

        provider.expect_touch().returning(|| ());
        provider.expect_healthcheck().returning(|| ());

        provider
            .expect_proxies()
            .returning(move || vec![ss_handler.clone(), ss_handler.clone()]);

        let handler = Handler::new(Group {
            providers: vec![Arc::new(provider)],
            ..Default::default()
        });
        run_test_suites_and_cleanup(handler, container, Suite::all()).await
    }
}
