use crate::app::dns::{ThreadSafeDNSResolver, helper::build_dns_response_message};
use hickory_proto::{op::Message, rr::RecordType};
use tracing::debug;

pub async fn exchange_with_resolver<'a>(
    resolver: &'a ThreadSafeDNSResolver,
    req: &'a Message,
) -> Result<Message, watfaq_dns::DNSError> {
    let query = req.queries.first().ok_or_else(|| {
        watfaq_dns::DNSError::InvalidOpQuery("malformed query message".into())
    })?;
    // HTTPS and SVCB records can carry real addresses (ipv4hint, ipv6hint). A
    // client that connects to one bypasses the fake IP and the domain rules.
    if matches!(query.query_type(), RecordType::HTTPS | RecordType::SVCB) {
        let name = query.name().to_ascii();
        let mut host = name.trim_end_matches('.');
        // Service labels come before the host: _8443._https.example.com.
        while host.starts_with('_')
            && let Some((_, parent)) = host.split_once('.')
        {
            host = parent;
        }
        if resolver.answers_with_fake_ip(host).await {
            return Ok(build_dns_response_message(req, true));
        }
    }
    if let Some(response) = resolver.local_response(req).await {
        return Ok(response);
    }
    resolver.exchange(req).await.map_err(|e| {
        debug!("dns resolve error: {}", e);
        watfaq_dns::DNSError::QueryFailed(e.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::dns::MockClashResolver;
    use hickory_proto::{
        op::Query,
        rr::{Name, RData, Record, RecordType, rdata::TXT},
    };
    use std::sync::Arc;

    #[tokio::test]
    async fn fake_ip_listener_passes_excluded_names_to_exchange()
    -> anyhow::Result<()> {
        use watfaq_dns::DnsMessageExchanger as _;

        for (kind, answers) in [
            (
                RecordType::A,
                vec![
                    RData::A("192.0.2.1".parse()?),
                    RData::A("192.0.2.2".parse()?),
                ],
            ),
            (RecordType::AAAA, vec![RData::AAAA("fd00::1".parse()?)]),
        ] {
            let mut request = Message::query();
            let name = Name::from_ascii("router.lan.")?;
            request.add_query(Query::query(name.clone(), kind));
            let mut upstream = build_dns_response_message(&request, false);
            upstream.add_answers(
                answers
                    .into_iter()
                    .map(|data| Record::from_rdata(name.clone(), 300, data)),
            );
            let mut resolver = MockClashResolver::new();
            resolver.expect_ipv6().return_const(false);
            resolver.expect_fake_ip_enabled().return_const(true);
            resolver.expect_local_response().return_const(None);
            let response = upstream.clone();
            resolver
                .expect_exchange()
                .once()
                .returning(move |_| Ok(response.clone()));
            let exchanger = crate::app::dns::server::DnsMessageExchanger {
                resolver: Arc::new(resolver),
            };
            assert!(exchanger.ipv6());
            assert_eq!(exchanger.exchange(&request).await?, upstream);
        }
        Ok(())
    }

    #[tokio::test]
    async fn missing_question_is_rejected_before_resolution() {
        let resolver: ThreadSafeDNSResolver = Arc::new(MockClashResolver::new());
        let result = exchange_with_resolver(&resolver, &Message::query()).await;
        assert!(matches!(
            result,
            Err(watfaq_dns::DNSError::InvalidOpQuery(_))
        ));
    }

    #[tokio::test]
    async fn service_records_are_hidden_only_for_fake_ip_names() {
        for (kind, name) in [
            (RecordType::HTTPS, "example.test."),
            (RecordType::HTTPS, "_8443._https.example.test."),
            (RecordType::SVCB, "_853._dns.example.test."),
        ] {
            for fake in [true, false] {
                let mut request = Message::query();
                let name = Name::from_ascii(name).unwrap();
                request.add_query(Query::query(name.clone(), kind));
                // The record type doesn't matter for passing it through.
                let mut upstream = build_dns_response_message(&request, true);
                upstream.add_answer(Record::from_rdata(
                    name,
                    60,
                    RData::TXT(
                        TXT::try_new(std::iter::once(b"answer".as_slice())).unwrap(),
                    ),
                ));
                let expected = if fake {
                    build_dns_response_message(&request, true)
                } else {
                    upstream.clone()
                };
                let mut resolver = MockClashResolver::new();
                resolver.expect_local_response().return_const(None);
                resolver
                    .expect_answers_with_fake_ip()
                    .withf(|host| host == "example.test")
                    .return_const(fake);
                resolver
                    .expect_exchange()
                    .times(usize::from(!fake))
                    .returning(move |_| Ok(upstream.clone()));
                let resolver: ThreadSafeDNSResolver = Arc::new(resolver);
                let response =
                    exchange_with_resolver(&resolver, &request).await.unwrap();
                assert_eq!(response, expected);
            }
        }
    }

    #[tokio::test]
    async fn fake_ip_preserves_upstream_txt_answer() {
        let mut request = Message::query();
        let name = Name::from_ascii("example.test.").unwrap();
        request.add_query(Query::query(name.clone(), RecordType::TXT));
        let answer = Record::from_rdata(
            name,
            60,
            RData::TXT(
                TXT::try_new(std::iter::once(b"example".as_slice())).unwrap(),
            ),
        );
        let mut upstream = build_dns_response_message(&request, true);
        upstream.add_answer(answer);
        let expected = upstream.clone();
        let mut resolver = MockClashResolver::new();
        resolver.expect_local_response().return_const(None);
        resolver
            .expect_exchange()
            .withf(|req| req.queries[0].query_type() == RecordType::TXT)
            .once()
            .return_once(move |_| Ok(upstream));
        let resolver: ThreadSafeDNSResolver = Arc::new(resolver);
        let response = exchange_with_resolver(&resolver, &request).await.unwrap();
        assert_eq!(response, expected);
    }
}
