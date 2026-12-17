use std::collections::HashMap;

use crate::{
    Error,
    config::{
        config::{
            FileRuleProvider, HttpRuleProvider, InlineRuleProvider, RuleProviderDef,
        },
        def,
    },
};

pub(super) fn convert(
    before: Option<HashMap<String, def::RuleProviderDef>>,
) -> crate::Result<HashMap<String, RuleProviderDef>> {
    before
        .unwrap_or_default()
        .into_iter()
        .map(|(name, provider)| {
            let missing_path = || {
                Error::InvalidConfig(format!(
                    "missing path for rule provider '{name}' after desugaring"
                ))
            };
            let converted = match provider {
                def::RuleProviderDef::Http(h) => {
                    RuleProviderDef::Http(HttpRuleProvider {
                        url: h.url,
                        interval: h.interval,
                        behavior: h.behavior,
                        path: h.path.ok_or_else(missing_path)?,
                        format: h.format,
                        inline_rules: h.inline_rules,
                        header: h.header,
                    })
                }
                def::RuleProviderDef::File(f) => {
                    RuleProviderDef::File(FileRuleProvider {
                        path: f.path,
                        interval: f.interval,
                        behavior: f.behavior,
                        format: f.format,
                        inline_rules: f.inline_rules,
                    })
                }
                def::RuleProviderDef::Inline(i) => {
                    RuleProviderDef::Inline(InlineRuleProvider {
                        path: i.path.ok_or_else(missing_path)?,
                        behavior: i.behavior,
                        inline_rules: i.inline_rules,
                    })
                }
            };
            Ok((name, converted))
        })
        .collect()
}
