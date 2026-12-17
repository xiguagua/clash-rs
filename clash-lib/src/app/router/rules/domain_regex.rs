use crate::{
    app::router::rules::RuleMatcher,
    common::domain_name::unicode_domain,
    session::{Session, SocksAddr},
};

#[derive(Clone)]
pub struct DomainRegex {
    pub regex: regex::Regex,
    pub target: String,
}

impl std::fmt::Display for DomainRegex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} suffix {}", self.target, self.regex)
    }
}

impl RuleMatcher for DomainRegex {
    fn apply(&self, sess: &Session) -> bool {
        match &sess.destination {
            SocksAddr::Ip(_) => false,
            SocksAddr::Domain(domain, _) => {
                self.regex.is_match(domain)
                    || unicode_domain(domain)
                        .is_some_and(|domain| self.regex.is_match(&domain))
            }
        }
    }

    fn target(&self) -> &str {
        self.target.as_str()
    }

    fn payload(&self) -> String {
        self.regex.to_string()
    }

    fn type_name(&self) -> &str {
        "DomainRegex"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_unicode_regex_matches_a_punycode_name() -> anyhow::Result<()> {
        for (regex, expected) in [
            ("^mein.*\u{fc}cher\\.test$", true),
            ("^xn--.*\\.test$", true),
            (r"^meinb\x{fc}cher\.", true),
            ("\u{e4}", false),
        ] {
            let rule = DomainRegex {
                regex: regex::Regex::new(regex)?,
                target: "PROXY".to_owned(),
            };
            let sess = Session {
                destination: SocksAddr::Domain("xn--meinbcher-u9a.test".into(), 443),
                ..Default::default()
            };
            assert_eq!(rule.apply(&sess), expected, "{regex}");
        }
        Ok(())
    }
}
