use super::DesugarAction;
use crate::config::def::{Config, DnsHijack, TunDnsMode};

pub(super) struct RoutingMarkToTunMark;

impl DesugarAction for RoutingMarkToTunMark {
    fn desugar(config: &mut Config) -> crate::Result<()> {
        if let Some(tun) = &mut config.tun {
            tun.so_mark = tun.so_mark.or(config.routing_mark);
        }
        Ok(())
    }
}

/// Apply shared profile DNS defaults. Gateway selection still depends on the
/// validated Fake IP pools and platform-specific routing support.
pub(super) struct SharedTunDefaults;

impl DesugarAction for SharedTunDefaults {
    fn desugar(config: &mut Config) -> crate::Result<()> {
        let Some(tun) = &mut config.tun else {
            return Ok(());
        };
        // An explicit DNS mode itself selects shared defaults.
        if tun.uses_shared_profile_defaults() {
            tun.dns_mode.get_or_insert(TunDnsMode::Auto);
            if config.dns.enable && tun.dns_hijack.is_none() {
                tun.dns_hijack = Some(DnsHijack::List(vec!["any:53".into()]));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context;

    #[test]
    fn only_shared_profiles_inherit_adapter_dns_defaults() -> anyhow::Result<()> {
        for (fields, shared) in [
            ("enable: true", false),
            ("strict-route: true", false),
            ("stack: mixed", true),
            ("auto-route: false", true),
            ("auto-detect-interface: false", true),
            ("route-address: [192.0.2.0/24]", true),
            ("route-exclude-address: [192.0.2.0/24]", true),
        ] {
            for dns in [true, false] {
                let mut config =
                    format!("dns: {{enable: {dns}}}\ntun: {{{fields}}}")
                        .parse::<Config>()?;
                for _ in 0..2 {
                    config.desugar()?;
                    let tun = config.tun.as_ref().context("missing tun")?;
                    assert_eq!(
                        tun.dns_mode,
                        shared.then_some(TunDnsMode::Auto),
                        "{fields}"
                    );
                    if shared && dns {
                        assert!(
                            matches!(&tun.dns_hijack, Some(DnsHijack::List(targets)) if targets == &["any:53"])
                        );
                    } else {
                        assert!(tun.dns_hijack.is_none());
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn preserves_explicit_tun_dns_options() -> anyhow::Result<()> {
        for hijack in ["true", "false", "[]", "['192.0.2.53:53']"] {
            let mut config = format!(
                "dns: {{enable: true}}\ntun: {{dns-mode: disabled, dns-hijack: \
                 {hijack}}}"
            )
            .parse::<Config>()?;
            let before = serde_yaml::to_value(&config.tun)?;
            config.desugar()?;
            assert_eq!(serde_yaml::to_value(&config.tun)?, before);
        }
        Ok(())
    }

    #[test]
    fn inherits_routing_mark_only_for_an_existing_tun_without_a_mark()
    -> anyhow::Result<()> {
        let mut config = "routing-mark: 2097152".parse::<Config>()?;
        config.desugar()?;
        assert!(config.tun.is_none());
        for (fields, expected) in [
            ("", 2097152),
            ("so-mark: 0", 0),
            ("so-mark: 8388608", 8388608),
        ] {
            let mut config = format!("routing-mark: 2097152\ntun: {{{fields}}}")
                .parse::<Config>()?;
            config.desugar()?;
            assert_eq!(config.routing_mark, Some(2097152.into()));
            assert_eq!(
                config.tun.as_ref().context("missing tun")?.so_mark,
                Some(expected.into())
            );
            let runtime = crate::config::RuntimeConfig::try_from(config)?;
            assert_eq!(runtime.tun.so_mark, Some(expected.into()));
        }
        Ok(())
    }
}
