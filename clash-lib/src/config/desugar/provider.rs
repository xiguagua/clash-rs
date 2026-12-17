use super::DesugarAction;
use crate::{
    common::utils::md5_str,
    config::{
        def::{Config, RuleProviderDef},
        listener::InboundProviderDef,
        proxy::OutboundProxyProviderDef,
    },
};

pub(super) struct ProviderKeysToNames;

impl DesugarAction for ProviderKeysToNames {
    fn desugar(config: &mut Config) -> crate::Result<()> {
        // Provider names are skipped by serde. The map key is authoritative.
        if let Some(providers) = &mut config.proxy_provider {
            for (name, provider) in providers {
                provider.set_name(name.clone());
            }
        }
        if let Some(providers) = &mut config.inbound_provider {
            for (name, provider) in providers {
                provider.set_name(name.clone());
            }
        }
        Ok(())
    }
}

pub(super) struct ImplicitProviderPaths;

impl DesugarAction for ImplicitProviderPaths {
    fn desugar(config: &mut Config) -> crate::Result<()> {
        if let Some(providers) = &mut config.proxy_provider {
            for provider in providers.values_mut() {
                if let OutboundProxyProviderDef::Http(http) = provider {
                    http.cache_path();
                }
            }
        }
        if let Some(providers) = &mut config.inbound_provider {
            for provider in providers.values_mut() {
                if let InboundProviderDef::Http(http) = provider {
                    http.cache_path();
                }
            }
        }
        if let Some(providers) = &mut config.rule_provider {
            for (name, provider) in providers {
                let (path, key) = match provider {
                    RuleProviderDef::Http(http) => (&mut http.path, &http.url),
                    RuleProviderDef::Inline(inline) => (&mut inline.path, name),
                    RuleProviderDef::File(_) => continue,
                };
                path.get_or_insert_with(|| {
                    format!("rules/{}", md5_str(key.as_bytes()))
                });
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
    fn fills_only_missing_cache_paths_before_runtime_conversion()
    -> anyhow::Result<()> {
        let mut config = r#"
proxy-providers:
  proxy: {type: http, url: 'https://example.org/provider'}
inbound-providers:
  inbound: {type: http, url: 'https://example.org/provider'}
rule-providers:
  http: {type: http, behavior: domain, url: 'https://example.org/provider'}
  inline: {type: inline, behavior: domain, payload: []}
  custom: {type: inline, behavior: domain, payload: [], path: keep.yaml}
  local: {type: file, behavior: domain, path: local.yaml}
"#
        .parse::<Config>()?;
        config.desugar()?;
        config.desugar()?;
        let hash = "3a21b9726a70febf6cf8252c654f8b61";
        let OutboundProxyProviderDef::Http(proxy) = &config
            .proxy_provider
            .as_ref()
            .context("missing proxy_provider")?["proxy"]
        else {
            anyhow::bail!("expected HTTP proxy provider")
        };
        let InboundProviderDef::Http(inbound) = &config
            .inbound_provider
            .as_ref()
            .context("missing inbound_provider")?["inbound"]
        else {
            anyhow::bail!("expected HTTP inbound provider")
        };
        assert_eq!(
            proxy.path.as_ref().context("missing proxy path")?,
            &format!("proxy_providers/{hash}.yaml")
        );
        assert_eq!(
            inbound.path.as_ref().context("missing inbound path")?,
            &format!("inbound_providers/{hash}.yaml")
        );
        let rules = config
            .rule_provider
            .as_ref()
            .context("missing rule_provider")?;
        let path = |name: &str| match &rules[name] {
            RuleProviderDef::Http(p) => p.path.as_deref(),
            RuleProviderDef::Inline(p) => p.path.as_deref(),
            RuleProviderDef::File(p) => Some(p.path.as_str()),
        };
        assert_eq!(
            path("http").context("missing http path")?,
            format!("rules/{hash}")
        );
        assert_eq!(
            path("inline").context("missing inline path")?,
            format!("rules/{}", md5_str(b"inline"))
        );
        assert_eq!(path("custom").context("missing custom path")?, "keep.yaml");
        assert_eq!(path("local").context("missing local path")?, "local.yaml");
        Ok(())
    }

    #[test]
    fn map_keys_name_http_and_file_providers() -> anyhow::Result<()> {
        let mut config = r#"
proxy-providers:
  proxies: {type: http, url: 'https://example.org/proxies'}
  local: {type: file, path: proxies.yaml}
inbound-providers:
  listeners: {type: http, url: 'https://example.org/listeners'}
  static: {type: file, path: listeners.yaml}
"#
        .parse::<Config>()?;
        for _ in 0..2 {
            config.desugar()?;
            for (key, provider) in config
                .proxy_provider
                .as_ref()
                .context("missing proxy_provider")?
            {
                let name = match provider {
                    OutboundProxyProviderDef::Http(p) => &p.name,
                    OutboundProxyProviderDef::File(p) => &p.name,
                };
                assert_eq!(name, key);
            }
            for (key, provider) in config
                .inbound_provider
                .as_ref()
                .context("missing inbound_provider")?
            {
                let name = match provider {
                    InboundProviderDef::Http(p) => &p.name,
                    InboundProviderDef::File(p) => &p.name,
                };
                assert_eq!(name, key);
            }
        }
        Ok(())
    }
}
