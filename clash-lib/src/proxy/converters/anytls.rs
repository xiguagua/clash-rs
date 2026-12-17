use std::time::Duration;

use tracing::warn;

use crate::{
    common::tls_fingerprint::ClientFingerprint,
    config::internal::proxy::OutboundAnytls,
    proxy::{
        HandlerCommonOptions,
        anytls::{Handler, HandlerOptions, PoolOptions},
        transport::{TLSOptions, TlsClient, TransportLayer},
    },
};

const DEFAULT_ALPN: [&str; 2] = ["h2", "http/1.1"];

impl TryFrom<OutboundAnytls> for Handler {
    type Error = crate::Error;

    fn try_from(value: OutboundAnytls) -> Result<Self, Self::Error> {
        (&value).try_into()
    }
}

impl TryFrom<&OutboundAnytls> for Handler {
    type Error = crate::Error;

    fn try_from(s: &OutboundAnytls) -> Result<Self, Self::Error> {
        let skip_cert_verify = s.skip_cert_verify.unwrap_or_default();
        if skip_cert_verify {
            warn!(
                "skipping TLS cert verification for {}",
                s.common_opts.server
            );
        }
        Ok(Handler::new(HandlerOptions {
            name: s.common_opts.name.to_owned(),
            common_opts: HandlerCommonOptions {
                connector: s.common_opts.connect_via.clone(),
            },
            server: s.common_opts.server.to_owned(),
            port: s.common_opts.port,
            password: s.password.clone(),
            udp: s.udp.unwrap_or_default(),
            tls: {
                let client = TlsClient::new(TLSOptions {
                    skip_cert_verify,
                    sni: s.sni.as_ref().unwrap_or(&s.common_opts.server).clone(),
                    alpn: s
                        .alpn
                        .clone()
                        .unwrap_or_else(|| DEFAULT_ALPN.map(str::to_owned).to_vec()),
                    tls_cert: s.tls_cert.clone(),
                    tls_key: s.tls_key.clone(),
                    client_fingerprint: ClientFingerprint::from_config(
                        s.client_fingerprint.as_deref(),
                        &s.common_opts.name,
                    ),
                    fingerprint: s.fingerprint.clone(),
                })?;
                Some(TransportLayer::Tls(client))
            },
            transport: None,
            pool: PoolOptions {
                check_interval: s
                    .idle_session_check_interval
                    .map(Duration::from_secs),
                idle_timeout: s.idle_session_timeout.map(Duration::from_secs),
                min_idle: s
                    .min_idle_session
                    .map_or(0, |n| usize::try_from(n).unwrap_or(usize::MAX)),
            },
        }))
    }
}
