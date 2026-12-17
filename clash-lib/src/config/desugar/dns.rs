use super::DesugarAction;
use crate::config::{
    def::{Config, DNSListen},
    utils::OneOrMany,
};

pub(super) struct DnsListenToMultiple;

impl DesugarAction for DnsListenToMultiple {
    fn desugar(config: &mut Config) -> crate::Result<()> {
        if let Some(listen) = config.dns.listen.take() {
            config.dns.listen = Some(DNSListen::Multiple(listen.into_multiple()));
        }
        Ok(())
    }
}

pub(super) struct SingleValuesToLists;

impl DesugarAction for SingleValuesToLists {
    fn desugar(config: &mut Config) -> crate::Result<()> {
        // Rewrite in place to retain first-match order in nameserver-policy.
        for value in config
            .hosts
            .values_mut()
            .chain(config.dns.nameserver_policy.values_mut())
        {
            if let OneOrMany::One(single) = value {
                *value = OneOrMany::Many(vec![std::mem::take(single)]);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::dns;

    #[test]
    fn expands_hosts_and_policy_values_without_reordering() -> anyhow::Result<()> {
        let mut config = r#"
hosts:
  device.test: 192.0.2.1
  dual.test: [192.0.2.2, '2001:db8::1']
dns:
  nameserver-policy:
    z.test: 192.0.2.53
    a.test: [192.0.2.54, 192.0.2.55]
"#
        .parse::<Config>()?;
        for _ in 0..2 {
            config.desugar()?;
            let policy = &config.dns.nameserver_policy;
            assert!(policy.keys().map(String::as_str).eq(["z.test", "a.test"]));
            for (value, expected) in [
                (&config.hosts["device.test"], &["192.0.2.1"][..]),
                (
                    &config.hosts["dual.test"],
                    &["192.0.2.2", "2001:db8::1"][..],
                ),
                (&policy["z.test"], &["192.0.2.53"][..]),
                (&policy["a.test"], &["192.0.2.54", "192.0.2.55"][..]),
            ] {
                assert!(matches!(value, OneOrMany::Many(_)));
                assert_eq!(value.as_slice(), expected);
            }
        }
        Ok(())
    }

    #[test]
    fn scalar_listen_only_enables_udp() -> anyhow::Result<()> {
        let mut config = "dns: {listen: '127.0.0.1:5353'}".parse::<Config>()?;
        let direct = dns::Config::try_from(&config)?;
        config.desugar()?;
        let Some(DNSListen::Multiple(listen)) = &config.dns.listen else {
            anyhow::bail!("expected expanded DNS listener");
        };
        assert_eq!(listen.udp.as_deref(), Some("127.0.0.1:5353"));
        assert!(listen.tcp.is_none());
        let runtime = crate::config::RuntimeConfig::try_from(config)?;
        assert_eq!(runtime.dns.listen.udp, direct.listen.udp);
        assert!(runtime.dns.listen.tcp.is_none());
        Ok(())
    }

    #[test]
    fn preserves_explicit_and_absent_listeners() -> anyhow::Result<()> {
        for yaml in [
            "{}",
            "dns: {listen: {tcp: '127.0.0.1:5353', dot: {addr: '127.0.0.1:853'}}}",
        ] {
            let mut config = yaml.parse::<Config>()?;
            let original = config.dns.listen.clone();
            config.desugar()?;
            assert_eq!(config.dns.listen, original);
        }
        Ok(())
    }
}
