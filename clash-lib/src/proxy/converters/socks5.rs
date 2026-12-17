use crate::{
    config::internal::proxy::OutboundSocks5,
    proxy::{
        HandlerCommonOptions,
        socks::outbound::{Handler, HandlerOptions},
        transport::{TLSOptions, TlsClient, TransportLayer},
    },
};

impl TryFrom<OutboundSocks5> for Handler {
    type Error = crate::Error;

    fn try_from(value: OutboundSocks5) -> Result<Self, Self::Error> {
        (&value).try_into()
    }
}

impl TryFrom<&OutboundSocks5> for Handler {
    type Error = crate::Error;

    fn try_from(s: &OutboundSocks5) -> Result<Self, Self::Error> {
        let tls_client = if s.tls {
            Some(TransportLayer::Tls(TlsClient::new(TLSOptions {
                skip_cert_verify: s.skip_cert_verify,
                sni: s.sni.as_ref().unwrap_or(&s.common_opts.server).clone(),
                ..Default::default()
            })?))
        } else {
            None
        };
        let h = Handler::new(HandlerOptions {
            name: s.common_opts.name.to_owned(),
            common_opts: HandlerCommonOptions {
                connector: s.common_opts.connect_via.clone(),
            },
            server: s.common_opts.server.to_owned(),
            port: s.common_opts.port,
            user: s.username.clone(),
            password: s.password.clone(),
            udp: s.udp,
            tls_client,
        });
        Ok(h)
    }
}
