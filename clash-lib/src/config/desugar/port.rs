use tracing::warn;

use super::DesugarAction;
use crate::config::{
    def::{Config, Port},
    listener::{CommonInboundOpts, InboundOpts},
};

pub(super) struct TopLevelPortsToListeners;

impl DesugarAction for TopLevelPortsToListeners {
    fn desugar(config: &mut Config) -> crate::Result<()> {
        let listen = config.effective_bind_address();
        let mut add =
            |port: Option<Port>,
             protocol: &str,
             build: fn(CommonInboundOpts) -> InboundOpts| {
                let Some(Port(port)) = port else {
                    return;
                };
                let listener = |allow_lan| {
                    build(CommonInboundOpts {
                        name: format!("{protocol}-IN"),
                        listen,
                        port,
                        allow_lan,
                        fw_mark: config.routing_mark,
                    })
                };
                let listeners = config.listeners.get_or_insert_default();
                // The same listener with its own allow-lan takes precedence.
                if [None, Some(true), Some(false)]
                    .into_iter()
                    .any(|allow_lan| listeners.contains(&listener(allow_lan)))
                {
                    warn!("Duplicate {protocol} inbound listener found: {port}");
                } else {
                    listeners.push(listener(None));
                }
            };

        add(config.port.take(), "HTTP", |common_opts| {
            InboundOpts::Http { common_opts }
        });
        add(config.socks_port.take(), "SOCKS", |common_opts| {
            InboundOpts::Socks {
                common_opts,
                udp: true,
            }
        });
        add(config.mixed_port.take(), "MIXED", |common_opts| {
            InboundOpts::Mixed {
                common_opts,
                udp: true,
            }
        });
        #[cfg(feature = "redir")]
        add(config.redir_port.take(), "REDIR", |common_opts| {
            InboundOpts::Redir { common_opts }
        });
        #[cfg(feature = "tproxy")]
        add(config.tproxy_port.take(), "TPROXY", |common_opts| {
            InboundOpts::TProxy {
                common_opts,
                udp: true,
                dns_hijack: true,
            }
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Context;
    use std::collections::HashSet;

    use super::*;
    use crate::config::{RuntimeConfig, config::BindAddress};

    #[test]
    fn expands_enabled_ports_with_listener_defaults() -> anyhow::Result<()> {
        let mut config = r#"
port: "7890"
socks-port: 7891
mixed-port: 7892
redir-port: 7893
tproxy-port: 7894
ipv6: true
allow-lan: true
routing-mark: 2097152
"#
        .parse::<Config>()?;

        config.desugar()?;
        assert!(config.port.is_none());
        assert!(config.socks_port.is_none());
        assert!(config.mixed_port.is_none());
        assert_eq!(config.redir_port.is_none(), cfg!(feature = "redir"));
        assert_eq!(config.tproxy_port.is_none(), cfg!(feature = "tproxy"));

        let listeners = config.listeners.clone().context("missing listeners")?;
        let expected = [
            ("HTTP-IN", 7890),
            ("SOCKS-IN", 7891),
            ("MIXED-IN", 7892),
            #[cfg(feature = "redir")]
            ("REDIR-IN", 7893),
            #[cfg(feature = "tproxy")]
            ("TPROXY-IN", 7894),
        ];
        assert_eq!(listeners.len(), expected.len());
        for (listener, (name, port)) in listeners.iter().zip(expected) {
            let opts = listener.common_opts();
            assert_eq!(opts.name, name);
            assert_eq!(opts.port, port);
            assert_eq!(opts.listen, BindAddress::dual_stack());
            // Follows the top-level setting.
            assert_eq!(opts.allow_lan, None);
            assert_eq!(opts.fw_mark, config.routing_mark);
        }
        assert!(matches!(listeners[0], InboundOpts::Http { .. }));
        assert!(matches!(listeners[1], InboundOpts::Socks { udp: true, .. }));
        assert!(matches!(listeners[2], InboundOpts::Mixed { udp: true, .. }));
        #[cfg(feature = "redir")]
        assert!(matches!(listeners[3], InboundOpts::Redir { .. }));
        #[cfg(feature = "tproxy")]
        assert!(matches!(
            listeners.last(),
            Some(InboundOpts::TProxy {
                udp: true,
                dns_hijack: true,
                ..
            })
        ));

        config.desugar()?;
        assert_eq!(config.listeners.as_ref(), Some(&listeners));
        let runtime = RuntimeConfig::try_from(config)?;
        assert_eq!(runtime.general.bind_address, BindAddress::dual_stack());
        assert_eq!(runtime.listeners, HashSet::from_iter(listeners));
        Ok(())
    }

    #[test]
    fn keeps_native_listeners_and_skips_exact_duplicates() -> anyhow::Result<()> {
        let mut config = r#"
ipv6: true
bind-address: localhost
port: 7890
socks-port: 7891
listeners:
  - {name: HTTP-IN, type: http, listen: 127.0.0.1, port: 7890}
  - {name: extra, type: socks, listen: 127.0.0.1, port: 7891}
"#
        .parse::<Config>()?;
        let native = config.listeners.clone().context("missing listeners")?;
        config.desugar()?;
        let listeners = config.listeners.context("missing listeners")?;
        assert_eq!(listeners.len(), 3);
        assert_eq!(listeners[..2], native);
        let socks = listeners[2].common_opts();
        assert_eq!(socks.name, "SOCKS-IN");
        assert_eq!(socks.listen, BindAddress::local());
        assert_eq!(socks.allow_lan, None);
        Ok(())
    }

    #[test]
    fn listener_with_its_own_allow_lan_replaces_the_shortcut() -> anyhow::Result<()>
    {
        for allow_lan in ["", ", allow-lan: true", ", allow-lan: false"] {
            let mut config = format!(
                "{{port: 7890, bind-address: 0.0.0.0, listeners: [{{name: HTTP-IN, \
                 type: http, listen: 0.0.0.0, port: 7890{allow_lan}}}]}}"
            )
            .parse::<Config>()?;
            let explicit = config.listeners.clone();
            config.desugar()?;
            assert_eq!(config.listeners, explicit, "{allow_lan}");
        }
        Ok(())
    }

    #[test]
    fn no_shortcuts_leave_listeners_unset() -> anyhow::Result<()> {
        let mut config = Config::default();
        config.desugar()?;
        assert!(config.listeners.is_none());
        Ok(())
    }
}
