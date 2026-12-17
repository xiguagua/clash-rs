/// Canonical form for destinations, routing rules and every domain key the DNS
/// module matches on (hosts, nameserver-policy, fallback-filter domains,
/// fake-ip filters): Punycode in lowercase with one trailing root dot removed.
/// DNS names are case-insensitive and clients may randomize case (0x20
/// encoding).
pub(crate) fn normalize_domain(domain: &str) -> String {
    let mut domain = punycode(domain).unwrap_or_else(|| domain.to_owned());
    if domain.ends_with('.') {
        domain.pop();
    }
    domain.make_ascii_lowercase();
    domain
}

/// `domain` with its non-ASCII labels in Punycode. Each label on its own: a
/// wildcard is not valid next to a right-to-left label.
pub(crate) fn punycode(domain: &str) -> Option<String> {
    if domain.is_ascii() {
        return Some(domain.to_owned());
    }
    let dots = ['.', '\u{3002}', '\u{ff0e}', '\u{ff61}'];
    let labels = domain.split(dots).map(|label| {
        if label.is_ascii() {
            return Some(label.to_owned());
        }
        // STD3 rejects symbols: a full-width one must not become a wildcard.
        let deny = idna::AsciiDenyList::STD3;
        let ascii = idna::domain_to_ascii_cow(label.as_bytes(), deny).ok()?;
        // Invisible characters alone convert to nothing.
        (!ascii.is_empty()).then(|| ascii.into_owned())
    });
    Some(labels.collect::<Option<Vec<_>>>()?.join("."))
}

/// A normalized `domain` as people read it, if that differs. For rules that
/// hold a part of a name: Punycode only covers whole labels.
pub(crate) fn unicode_domain(domain: &str) -> Option<String> {
    domain
        .contains("xn--")
        .then(|| idna::domain_to_unicode(domain).0)
}

#[cfg(test)]
mod tests {
    use super::normalize_domain;

    #[test]
    fn lowercases_and_strips_root_dot() {
        assert_eq!(normalize_domain("WwW.Example.COM."), "www.example.com");
        assert_eq!(normalize_domain("+.Example.com"), "+.example.com");
        assert_eq!(normalize_domain("example.com"), "example.com");
    }

    #[test]
    fn converts_to_punycode() {
        for (domain, expected) in [
            ("\u{4f8b}\u{5b50}.Test.", "xn--fsqu00a.test"),
            ("+.B\u{dc}CHER.test", "+.xn--bcher-kva.test"),
            ("_dns.b\u{fc}cher.test", "_dns.xn--bcher-kva.test"),
            ("+.\u{645}\u{62b}\u{627}\u{644}.test", "+.xn--mgbh0fb.test"),
            ("XN--bcher-KVA.test", "xn--bcher-kva.test"),
            // A full-width slash, and nothing but an invisible character
            ("a\u{ff0f}b.test", "a\u{ff0f}b.test"),
            ("\u{ad}", "\u{ad}"),
        ] {
            assert_eq!(normalize_domain(domain), expected);
        }
    }
}
